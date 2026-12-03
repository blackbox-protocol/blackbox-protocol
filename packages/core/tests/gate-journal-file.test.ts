// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol.
// BRANCH C step 4 (+ fixes from the reviews of c9eeb3f): the durable gate chain journal (file). Restart, torn tail, damaged header,
// damaged middle, single writer (no automatic reclaim), fencing, uncertain commits, consistency of receipts and claims, directory
// durability faults. Temporary directories and synthetic keys only.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { appendFileSync, mkdtempSync, readdirSync, readFileSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { ed25519PublicKey, issueAttestation, receiptContentHash } from "../src/index.ts";
import { createFileGateJournal } from "../src/gate-journal-file.ts";
import type { FileJournalCommit, FileJournalHead, FileJournalIntentClaim } from "../src/gate-journal-file.ts";

const dir = (): string => mkdtempSync(join(tmpdir(), "gjf-"));
// CI-FIX-3 (owner-approved GJF decision): rows pinned to the POSIX path (testFaults.platform "linux") fsync a directory, which a real
// Windows host refuses; on a Windows host they are NOT RUN, with this reason logged as a test diagnostic. Assertions unchanged.
const POSIX_ROWS_NOT_RUN = process.platform === "win32" ? "POSIX directory fsync: not run on Windows" : null;
const sk = (s: number): Uint8Array => new Uint8Array(32).map((_, i) => (s * 19 + i + 1) & 0xff);
const gsk = sk(5), gpk = ed25519PublicKey(gsk), csk = sk(6), cpk = ed25519PublicKey(csk);
const EMPTY: FileJournalHead = { counter: null, headHash: null };
let nn = 0;
const nonce = (): Uint8Array => { nn++; const b = new Uint8Array(16); b[0] = 0x4a; b[15] = nn & 0xff; b[14] = nn >> 8; return b; };
/** A gate receipt at (counter, prev). */
const gateReceipt = (counter: bigint, prev: Uint8Array | null): Uint8Array => issueAttestation({ issuerId: "gjf-gate", keyVersion: 0, secretKey: Uint8Array.from(gsk),
  publicKey: gpk, nonce: nonce(), counter, timestamp: "2026-11-29T12:00:00Z", bundleVersion: 0, payload: new Uint8Array([1]), streamId: "g", prevHash: prev });
/** A commit of one gate receipt after `head`. */
function commitAfter(head: FileJournalHead, claim?: FileJournalIntentClaim): { expected: FileJournalHead; next: FileJournalCommit; receipt: Uint8Array } {
  const counter = head.counter === null ? 0n : head.counter + 1n;
  const receipt = gateReceipt(counter, head.headHash);
  const next: FileJournalCommit = claim === undefined ? { counter, headHash: receiptContentHash(receipt), receipts: [receipt] }
    : { counter, headHash: receiptContentHash(receipt), receipts: [receipt], intent: claim };
  return { expected: head, next, receipt };
}
/** A caller intent and the claim made from it. */
function claimOf(scope: string, counter: bigint, expected: FileJournalHead, n?: Uint8Array): FileJournalIntentClaim {
  const nc = n ?? nonce();
  const intent = issueAttestation({ issuerId: "gjf-caller", keyVersion: 0, secretKey: Uint8Array.from(csk), publicKey: cpk, nonce: nc, counter,
    timestamp: "2026-11-29T12:00:00Z", bundleVersion: 0, payload: new Uint8Array([2]), streamId: scope, prevHash: expected.headHash });
  return { scope, expected, counter, nonce: nc, headHash: receiptContentHash(intent), idempotencyKey: receiptContentHash(intent).map((b) => b ^ 0x55), intent };
}
const log = (d: string): string => join(d, "journal.log");
/** Rows about storage use the explicit opt-out of receipt verification; GJF-3 and GJF-15 exercise verification itself. */
// allowUnprovenWindowsDurability: these rows test the format and the rules, and must also run on the Windows build machine.
const open = (d: string, o: Parameters<typeof createFileGateJournal>[1] = {}) => createFileGateJournal(d, { skipReceiptVerification: true, allowUnprovenWindowsDurability: true, ...o });

test("GJF-1 durability: commits survive close and reopen (gate head, intent seen-state, idempotency, archive)", () => {
  const d = dir();
  const a = open(d);
  const c1 = commitAfter(EMPTY, claimOf("s", 5n, EMPTY));
  assert.equal(a.commit("g", c1.expected, c1.next), true);
  const c2 = commitAfter(a.head("g"));
  assert.equal(a.commit("g", c2.expected, c2.next), true);
  a.close();
  const b = open(d);
  assert.equal(b.head("g").counter, 1n);
  assert.deepEqual(Buffer.from(b.head("g").headHash as Uint8Array), Buffer.from(c2.next.headHash));
  assert.equal(b.intentHead("s").counter, 5n);
  assert.equal(b.nonceSeen("s", (c1.next.intent as FileJournalIntentClaim).nonce), true);
  assert.equal(b.committed((c1.next.intent as FileJournalIntentClaim).idempotencyKey), true);
  assert.equal(b.history("g").length, 2);
  b.close();
});

test("GJF-2 the same compare-and-swap rules as the in-memory journal; a refused commit writes nothing", () => {
  const d = dir();
  const j = open(d);
  const c1 = commitAfter(EMPTY, claimOf("s", 5n, EMPTY));
  assert.equal(j.commit("g", c1.expected, c1.next), true);
  const size = statSync(log(d)).size;
  const stale = commitAfter(EMPTY);
  assert.equal(j.commit("g", stale.expected, stale.next), false, "stale gate head");
  const staleIntent = commitAfter(j.head("g"), claimOf("s", 6n, EMPTY));
  assert.equal(j.commit("g", staleIntent.expected, staleIntent.next), false, "stale intent head");
  const reused = commitAfter(j.head("g"), claimOf("s", 6n, j.intentHead("s"), (c1.next.intent as FileJournalIntentClaim).nonce));
  assert.equal(j.commit("g", reused.expected, reused.next), false, "nonce seen");
  assert.equal(statSync(log(d)).size, size);
  assert.equal(j.head("g").counter, 0n);
  j.close();
});

test("GJF-3 (Chair V1) inconsistent commits are refused before anything is written: broken receipt link, wrong head hash, claim not matching its intent, verifyReceipt false", () => {
  const d = dir();
  const j = open(d, { verifyReceipt: (r) => !(r[r.length - 1] === 0 && r[r.length - 2] === 0) });
  const c1 = commitAfter(EMPTY); j.commit("g", c1.expected, c1.next);
  const size = statSync(log(d)).size;
  const head = j.head("g");
  const unlinked = gateReceipt(1n, null);
  assert.throws(() => j.commit("g", head, { counter: 1n, headHash: receiptContentHash(unlinked), receipts: [unlinked] }), /receipt prev_hash/);
  const ok = commitAfter(head);
  assert.throws(() => j.commit("g", head, { ...ok.next, headHash: new Uint8Array(32) }), /record head hash/);
  const cl = claimOf("s", 9n, EMPTY);
  assert.throws(() => j.commit("g", head, { ...ok.next, intent: { ...cl, counter: 10n } }), /claim's counter or nonce/);
  assert.throws(() => j.commit("g", head, { ...ok.next, intent: { ...cl, headHash: new Uint8Array(32) } }), /claim's head hash/);
  const forged = Uint8Array.from(ok.receipt); forged[forged.length - 1] = 0; forged[forged.length - 2] = 0;
  assert.throws(() => j.commit("g", head, { counter: ok.next.counter, headHash: receiptContentHash(forged), receipts: [forged] }), /verifyReceipt/);
  assert.equal(statSync(log(d)).size, size);
  j.close();
});

test("GJF-4 torn tail: a short header, or an intact header with a short body, is cut at reopen; the journal continues from the record before it", () => {
  for (const cut of [5, 40]) {
    const d = dir();
    const j = open(d);
    const c1 = commitAfter(EMPTY); j.commit("g", c1.expected, c1.next);
    const good = statSync(log(d)).size;
    const c2 = commitAfter(j.head("g")); j.commit("g", c2.expected, c2.next);
    j.close();
    writeFileSync(log(d), readFileSync(log(d)).subarray(0, good + cut));
    const k = open(d);
    assert.equal(k.head("g").counter, 0n, `cut ${String(cut)}`);
    assert.equal(statSync(log(d)).size, good);
    const c3 = commitAfter(k.head("g"));
    assert.equal(k.commit("g", c3.expected, c3.next), true);
    k.close();
  }
});

test("GJF-5 (Chair B2) a damaged LENGTH in the last record's header is NOT taken for a torn tail: refused; only the operator rollback switch cuts it", () => {
  const d = dir();
  const j = open(d);
  const c1 = commitAfter(EMPTY); j.commit("g", c1.expected, c1.next);
  const good = statSync(log(d)).size;
  const c2 = commitAfter(j.head("g")); j.commit("g", c2.expected, c2.next); // acknowledged
  j.close();
  const b = Buffer.from(readFileSync(log(d))); b.writeUInt32BE(b.readUInt32BE(good + 4) + 128, good + 4); writeFileSync(log(d), b);
  assert.throws(() => open(d), /record header digest.*may be an acknowledged commit/);
  assert.equal(statSync(log(d)).size, b.length, "nothing was cut");
  const k = open(d, { rollBackDamagedLastRecord: true });
  assert.equal(k.head("g").counter, 0n, "the operator's explicit rollback");
  k.close();
});

test("GJF-6 a full-length last record with a bad payload digest is refused; only the operator rollback switch cuts it", () => {
  const d = dir();
  const j = open(d);
  const c1 = commitAfter(EMPTY); j.commit("g", c1.expected, c1.next);
  const c2 = commitAfter(j.head("g")); j.commit("g", c2.expected, c2.next);
  j.close();
  const b = Buffer.from(readFileSync(log(d))); b[b.length - 1] = (b[b.length - 1] as number) ^ 0xff; writeFileSync(log(d), b);
  assert.throws(() => open(d), /payload digest.*may be an acknowledged commit/);
  const k = open(d, { rollBackDamagedLastRecord: true });
  assert.equal(k.head("g").counter, 0n);
  k.close();
});

test("GJF-7 damage followed by more records, a spliced duplicate record, trailing garbage: the open is refused", () => {
  const d = dir();
  const j = open(d);
  const c1 = commitAfter(EMPTY); j.commit("g", c1.expected, c1.next);
  const one = Buffer.from(readFileSync(log(d)));
  const c2 = commitAfter(j.head("g")); j.commit("g", c2.expected, c2.next);
  j.close();
  const mid = Buffer.from(readFileSync(log(d))); mid[40] = (mid[40] as number) ^ 0xff;
  const e = dir(); writeFileSync(log(e), mid);
  assert.throws(() => open(e), /followed by more records/);
  const f = dir(); writeFileSync(log(f), Buffer.concat([one, one]));
  assert.throws(() => open(f), /breaks the journal rules/);
  const g = dir(); writeFileSync(log(g), one); appendFileSync(log(g), Buffer.alloc(40, 0x58));
  assert.throws(() => open(g), /bad magic/);
});

test("GJF-8 (45 + Chair B1) single writer, NO automatic reclaim: a live holder and a dead holder both refuse the open, with an operator message; after the operator removes the lock it opens", () => {
  const d = dir();
  const j = open(d);
  assert.throws(() => open(d), /which is running/);
  j.close();
  const e = dir();
  writeFileSync(join(e, "journal.lock"), "999999999\n7-1\n");
  assert.throws(() => open(e, { isAlive: () => false }), /not running; locks are never reclaimed automatically/);
  unlinkSync(join(e, "journal.lock")); // the operator's recovery step
  open(e).close();
  const f = dir();
  writeFileSync(join(f, "journal.lock"), "");
  assert.throws(() => open(f), /unreadable/);
});

test("GJF-9 (45 #2) lock tokens never repeat across opens: (pid, persisted open counter)", () => {
  const d = dir();
  const tokens: string[] = [];
  for (let i = 0; i < 3; i++) { const j = open(d); tokens.push(readFileSync(join(d, "journal.lock"), "utf8").split("\n")[1] as string); j.close(); }
  assert.equal(new Set(tokens).size, 3, tokens.join(","));
  assert.equal(readFileSync(join(d, "journal.opens"), "utf8").trim(), "3");
});

test("GJF-10 fencing: if the lock is no longer ours, the commit throws, nothing is written, and the journal stays unusable", () => {
  const d = dir();
  const j = open(d);
  const c1 = commitAfter(EMPTY); j.commit("g", c1.expected, c1.next);
  const size = statSync(log(d)).size;
  writeFileSync(join(d, "journal.lock"), `${String(process.pid)}\nsomeone-else\n`);
  const c2 = commitAfter(j.head("g"));
  assert.throws(() => j.commit("g", c2.expected, c2.next), /fenced/);
  assert.equal(statSync(log(d)).size, size);
  assert.throws(() => j.head("g"), /uncertain/);
});

test("GJF-11 (Chair B3) fault injection: a failed directory fsync refuses the open (nothing can be acknowledged under a name that may vanish); a failed commit fsync poisons; reopening resolves from the file", (t) => {
  const d = dir();
  // CI-FIX-2 (owner-approved): this row tests the POSIX path, so the host is pinned with testFaults.platform "linux"; assertions unchanged.
  if (POSIX_ROWS_NOT_RUN === null) assert.throws(() => open(d, { testFaults: { failDirectoryFsync: true, platform: "linux" } }), /directory fsync failed/);
  else t.diagnostic(`NOT RUN: GJF-11 row 1: ${POSIX_ROWS_NOT_RUN}`);
  const j = open(d, { testFaults: { failCommitFsync: true } });
  const c1 = commitAfter(EMPTY);
  assert.throws(() => j.commit("g", c1.expected, c1.next), /outcome uncertain/);
  assert.throws(() => j.head("g"), /uncertain/);
  unlinkSync(join(d, "journal.lock")); // operator recovery once the process holding it is gone
  const k = open(d);
  assert.equal(k.head("g").counter, 0n, "the record was written in full before the injected fsync failure, so reopening finds it (never acknowledged, never released)");
  k.close();
});

test("GJF-12 a caller mutating its buffers after commit cannot alter what was committed or what reopen reads", () => {
  const d = dir();
  const j = open(d);
  const c1 = commitAfter(EMPTY, claimOf("s", 1n, EMPTY));
  const keep = Buffer.from(c1.receipt);
  j.commit("g", c1.expected, c1.next);
  (c1.next.headHash as Uint8Array).fill(0); (c1.next.receipts[0] as Uint8Array).fill(0);
  j.close();
  const k = open(d);
  assert.deepEqual(Buffer.from(k.history("g")[0] as Uint8Array), keep);
  k.close();
});

test("GJF-13 (Chair B1 required test) three processes opening one journal at the same moment: exactly one gets it", async () => {
  const d = dir();
  const child = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "gjf-open-child.ts");
  const run = (): Promise<string> => new Promise((res) => {
    const p = spawn(process.execPath, ["--import", "tsx", child, d], { stdio: ["ignore", "pipe", "pipe"] });
    let out = ""; p.stdout.on("data", (b: Buffer) => { out += b.toString(); }); p.on("close", () => res(out.trim()));
  });
  const results = await Promise.all([run(), run(), run()]);
  console.log(`GJF-13 | ${results.join(" | ")}`);
  assert.equal(results.filter((r) => r === "OPENED").length, 1, results.join(" | "));
  assert.ok(results.filter((r) => r !== "OPENED").every((r) => r.startsWith("REFUSED")));
});

test("GJF-14 (Chair B1, re-review of 1380869) an operator rollback QUARANTINES the journal for good: reads work, no commit is accepted, not even after a plain reopen", () => {
  const d = dir();
  const j = open(d);
  const c1 = commitAfter(EMPTY); j.commit("g", c1.expected, c1.next);
  const c2 = commitAfter(j.head("g")); j.commit("g", c2.expected, c2.next); // R1 acknowledged
  j.close();
  const b = Buffer.from(readFileSync(log(d))); b[b.length - 1] = (b[b.length - 1] as number) ^ 0xff; writeFileSync(log(d), b);
  const k = open(d, { rollBackDamagedLastRecord: true });
  assert.equal(k.head("g").counter, 0n);
  const again = commitAfter(k.head("g")); // a DIFFERENT receipt at the discarded position 1
  assert.throws(() => k.commit("g", again.expected, again.next), /QUARANTINED/);
  k.close();
  const m = open(d);
  assert.throws(() => m.commit("g", again.expected, again.next), /QUARANTINED/, "the quarantine is durable");
  m.close();
});

test("GJF-15 (Chair B2, 45 note 1) refused by default: on Windows (durability not established) and without verifyReceipt (unkeyed digest)", () => {
  assert.throws(() => createFileGateJournal(dir(), { skipReceiptVerification: true, testFaults: { platform: "win32" } }), /not opened on Windows/);
  createFileGateJournal(dir(), { skipReceiptVerification: true, testFaults: { platform: "win32" }, allowUnprovenWindowsDurability: true }).close();
  // CI-FIX-2 (owner-approved): this row tests the POSIX path, so the host is pinned with testFaults.platform "linux"; assertions unchanged.
  assert.throws(() => createFileGateJournal(dir(), { testFaults: { platform: "linux" } }), /verifyReceipt is required/);
});

test("GJF-16 (45, re-review of 2b5c0bd) release guard: no shipped source sets allowUnprovenWindowsDurability or skipReceiptVerification (test files and the option's own definition excepted)", () => {
  const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
  const hits: string[] = [];
  const walk = (d: string): void => {
    for (const n of readdirSync(d)) {
      const p = join(d, n);
      if (n === "node_modules" || n === "dist" || n === "tests" || n === "fixtures") continue;
      if (statSync(p).isDirectory()) { walk(p); continue; }
      if (!/\.(ts|mts|js|mjs)$/.test(n) || p.endsWith(join("core", "src", "gate-journal-file.ts"))) continue;
      const t = readFileSync(p, "utf8");
      if (/allowUnprovenWindowsDurability\s*:\s*true|skipReceiptVerification\s*:\s*true/.test(t)) hits.push(p);
    }
  };
  for (const pkg of readdirSync(root)) { const src = join(root, pkg, "src"); try { if (statSync(src).isDirectory()) walk(src); } catch { /* no src */ } }
  assert.deepEqual(hits, [], "a shipped configuration can reach a non-authoritative journal mode");
});

test("GJF-17 (Chair B1, re-review of 2b5c0bd) the quarantine is durable BEFORE the cut: a crash between them leaves the journal quarantined and uncut", () => {
  const d = dir();
  const j = open(d);
  const c1 = commitAfter(EMPTY); j.commit("g", c1.expected, c1.next);
  const c2 = commitAfter(j.head("g")); j.commit("g", c2.expected, c2.next);
  j.close();
  const b = Buffer.from(readFileSync(log(d))); b[b.length - 1] = (b[b.length - 1] as number) ^ 0xff; writeFileSync(log(d), b);
  assert.throws(() => open(d, { rollBackDamagedLastRecord: true, testFaults: { crashAfterQuarantine: true } }), /injected crash/);
  assert.equal(statSync(log(d)).size, b.length, "not cut");
  assert.ok(readFileSync(join(d, "journal.quarantine"), "utf8").length > 0, "already quarantined");
  const k = open(d, { rollBackDamagedLastRecord: true });
  const again = commitAfter(k.head("g"));
  assert.throws(() => k.commit("g", again.expected, again.next), /QUARANTINED/);
  k.close();
});

test("GJF-18 (Chair B2) the journal reports nonAuthoritative in a development or unverified mode, and only then", (t) => {
  // CI-FIX-2 (owner-approved): these two rows test the POSIX path, so the host is pinned with testFaults.platform "linux"; assertions unchanged.
  if (POSIX_ROWS_NOT_RUN === null) {
    const a = createFileGateJournal(dir(), { verifyReceipt: () => true, testFaults: { platform: "linux" } }); assert.equal(a.nonAuthoritative, false); a.close();
    const b = createFileGateJournal(dir(), { skipReceiptVerification: true, testFaults: { platform: "linux" } }); assert.equal(b.nonAuthoritative, true); b.close();
  } else t.diagnostic(`NOT RUN: GJF-18 rows 1-2: ${POSIX_ROWS_NOT_RUN}`);
  const c = createFileGateJournal(dir(), { verifyReceipt: () => true, testFaults: { platform: "win32" }, allowUnprovenWindowsDurability: true }); assert.equal(c.nonAuthoritative, true); c.close();
});
