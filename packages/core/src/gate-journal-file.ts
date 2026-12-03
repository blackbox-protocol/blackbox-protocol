// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol.
//
// BRANCH C step 4 (design items/design/BRANCH-C-DESIGN-AGREED.md C-1, C-3, C-4, C-7; operator decisions CD1 = embedded
// single-process journal, CD2 = one gate key per instance): a DURABLE gate chain journal on the local file system, for the gate's
// eighth setup slot (structurally the gate package's GateChainJournal; the gate package may not import Node built-ins, so the file
// implementation lives here, at the subpath "@blackbox/core/gate-journal-file").
//
// Storage: one append-only log `journal.log` in the directory. Each commit is ONE record:
//   "BBJ2" | u32 big-endian payload length | first 8 bytes of SHA-256("BBJ2" | length)  (header integrity, Chair B2 on c9eeb3f)
//   | payload = canonical CBOR of the commit | SHA-256(payload)
// A commit returns true only after the record is written AND fsynced. On open the log is replayed with the same compare-and-swap
// rules the commit applies; a record that breaks them, or a damaged record followed by more data, refuses the open (fail-closed).
// An INCOMPLETE last record (shorter than its header says) is a torn write of a commit that never returned true: it is cut off
// (truncate + fsync) and the journal continues from the record before it. A full-length last record with a bad digest is refused
// (it may be a damaged acknowledged commit) unless the operator opens with acceptDamagedLastRecord. A write or fsync failure during a commit leaves the outcome uncertain, so the
// journal POISONS itself: every later call throws until it is reopened (reopening resolves the uncertainty from the file).
//
// Single writer (CD2): `journal.lock` is created atomically at open (temp file, fsync, hard link; EEXIST when held) and held for
// the life of the journal. It is NEVER reclaimed automatically (45 + Chair on c9eeb3f: reclaiming by path races a second
// reclaimer): an existing lock refuses the open, naming its holder and whether that process is running. Operator recovery after a
// crash: confirm no process uses this journal, then remove journal.lock. Before every append the lock is re-read; if it is no
// longer ours the commit throws and nothing is written (this detects an operator removing a live lock; it is not a guarantee
// against it: the re-read and the write are two steps). Lock tokens are (pid, a persisted open counter), so a recycled pid never
// repeats a token.
// Recovery checks (Chair V1 on c9eeb3f): every record's receipts must chain from the record's expected head (counters rising by one,
// each prev_hash the content hash of the receipt before it, the head hash the content hash of the last receipt), and an intent
// claim must match the intent bytes it carries (counter, nonce, predecessor, content hash). The same checks run on every commit
// before anything is written. A SHA-256 checksum detects damage; it does not authenticate a record against someone who can rewrite
// the file: for that, pass verifyReceipt (e.g. a check of each receipt's gate signature), which then runs on every receipt at open
// and at commit.
// Stated limits: one host, one process; not a shared or replicated journal; replay at open reads the whole log (O(size)); the log
// grows without compaction; the lock cannot detect a copied key running elsewhere (design C-7: claims nothing about that); a
// restored older copy of the log (a snapshot rollback) cannot be detected here (design test 14: a named limit until a Branch U floor).
import { closeSync, fsyncSync, ftruncateSync, linkSync, mkdirSync, openSync, readFileSync, renameSync, unlinkSync, writeSync } from "node:fs";
import { dirname, join } from "node:path";

import { cborDecode, cborEncodeDeterministic, sha256 } from "./primitives.ts";
import { parseCoseSign1, parseProtectedHeaders } from "./cose.ts";
import { receiptContentHash } from "./receipt-hashes.ts";
import type { CborValue } from "./cbor.ts";

const PROCESS_PID = process.pid;
const PROCESS_KILL = process.kill.bind(process);
const MAGIC = Uint8Array.from([0x42, 0x42, 0x4a, 0x32]); // "BBJ2"
const HEADER = 16; // magic(4) | length(4) | header digest(8)
const MAX_RECORD = 64 * 1024 * 1024;
// No randomness, clock or sleep here (core guard W1-REPLAY-GUARD: those live only in the replay tracker).

/** The head of a gate stream or of an intent scope (structurally the gate's GateJournalHead). */
export interface FileJournalHead { readonly counter: bigint | null; readonly headHash: Uint8Array | null }
/** The intent claim committed with a decision (structurally the gate's GateJournalIntentClaim). */
export interface FileJournalIntentClaim {
  readonly scope: string; readonly expected: FileJournalHead; readonly counter: bigint; readonly nonce: Uint8Array;
  readonly headHash: Uint8Array; readonly idempotencyKey: Uint8Array;
  /** The exact intent bytes the claim was made from (kept so recovery can check the claim against its evidence). */
  readonly intent: Uint8Array;
}
/** One commit (structurally the gate's GateJournalCommit). */
export interface FileJournalCommit {
  readonly counter: bigint; readonly headHash: Uint8Array; readonly receipts: ReadonlyArray<Uint8Array>; readonly intent?: FileJournalIntentClaim;
}
export interface FileGateJournal {
  /**
   * True when this journal was opened in a mode that cannot back authoritative decisions (allowUnprovenWindowsDurability on Windows,
   * or skipReceiptVerification). The gate reads it once at install; its decisions are then marked authoritative: false and the
   * library's protected-effect path (connector delivery) refuses them (Chair B2, re-review of 2b5c0bd).
   */
  readonly nonAuthoritative: boolean;
  head(streamId: string): FileJournalHead;
  intentHead(scope: string): FileJournalHead;
  nonceSeen(scope: string, nonce: Uint8Array): boolean;
  committed(idempotencyKey: Uint8Array): boolean;
  commit(streamId: string, expected: FileJournalHead, next: FileJournalCommit): boolean;
  /** Copies of every committed receipt of the stream, in commit order (audit and tests). */
  history(streamId: string): Uint8Array[];
  /** Release the lock and close the log. Later calls throw. */
  close(): void;
}
export interface FileGateJournalOptions {
  /** Liveness probe used only to word the refusal when a lock exists (tests). Default: process.kill(pid, 0), ESRCH = not running. */
  readonly isAlive?: (pid: number) => boolean;
  /**
   * OPERATOR ROLLBACK SWITCH, for incident recovery only. Default false. When the LAST record is damaged in a way that cannot tell a
   * torn write from damage to an ACKNOWLEDGED commit (a full-length record with a bad payload digest, or a record header that fails
   * its own digest), setting this CUTS that record. If it was acknowledged, the gate is rewound by one commit: its counter will be
   * issued again (two different receipts at one position: a fork) and the intent it consumed can be admitted again. Use it only
   * after establishing from outside the journal (logs, the receipts already released) that the record was never acknowledged.
   */
  readonly rollBackDamagedLastRecord?: boolean;
  /**
   * Authenticity check run on every receipt at open and at commit: verify the gate's signature under the INSTALLED gate key (set by
   * the deployer at startup, never by a request). The record digest is unkeyed, so without this check anyone who can write the
   * journal directory can forge committed state; REQUIRED unless skipReceiptVerification is set.
   */
  readonly verifyReceipt?: (receipt: Uint8Array) => boolean;
  /** Explicit opt-out of verifyReceipt: integrity against a party able to write the journal directory then rests on file permissions alone. */
  readonly skipReceiptVerification?: boolean;
  /**
   * Windows: the durability of new directory entries (the log, lock and open counter) is NOT established (a directory cannot be
   * fsynced there), so the journal REFUSES to open on Windows unless this is set, for development and tests only: a journal opened
   * with it must not be used for authoritative operation (Chair, re-review of 1380869).
   */
  readonly allowUnprovenWindowsDurability?: boolean;
  /** Fault injection for tests only. */
  readonly testFaults?: { readonly failDirectoryFsync?: boolean; readonly failCommitFsync?: boolean; readonly platform?: string; readonly crashAfterQuarantine?: boolean };
}
export class GateJournalFileError extends Error {
  constructor(message: string) { super(`gate journal file: ${message}`); this.name = "GateJournalFileError"; }
}

const hex = (b: Uint8Array): string => { let h = ""; for (let i = 0; i < b.length; i++) h += ((b[i] as number) < 16 ? "0" : "") + (b[i] as number).toString(16); return h; };
const same = (a: Uint8Array | null, b: Uint8Array | null): boolean => (a === null || b === null ? a === b : a.length === b.length && a.every((v, i) => v === b[i]));
const errCode = (e: unknown): string | undefined => (e as { code?: string } | undefined)?.code;
function defaultIsAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try { PROCESS_KILL(pid, 0); return true; } catch (e) { return errCode(e) !== "ESRCH"; }
}
/**
 * Persist a directory's entries (Chair B3 on c9eeb3f). POSIX: open the directory and fsync it; a failure THROWS (a file whose name
 * is not durable must not hold an acknowledged commit). Windows cannot open a directory for fsync; there the directory entry's
 * durability rests on NTFS metadata journaling and is NOT established by this module (stated limit).
 */
let IS_WINDOWS = process.platform === "win32";
function fsyncDir(dir: string, fail = false): void {
  if (IS_WINDOWS) return;
  if (fail) throw new GateJournalFileError(`directory fsync failed for ${dir} (injected)`);
  const fd = openSync(dir, "r");
  try { fsyncSync(fd); } finally { closeSync(fd); }
}

interface State {
  heads: Map<string, { counter: bigint; headHash: Uint8Array }>;
  intents: Map<string, { counter: bigint; headHash: Uint8Array; nonces: Set<string> }>;
  index: Set<string>;
  archive: Map<string, Uint8Array[]>;
}
/** Chair V1: a commit's receipts and claim must be internally consistent. Returns null when they are, else the reason. */
function inconsistency(expected: FileJournalHead, next: FileJournalCommit, verifyReceipt: ((r: Uint8Array) => boolean) | undefined): string | null {
  if (next.receipts.length === 0) return "no receipts";
  let prev = expected.headHash, lastCounter: bigint | null = null;
  for (const r of next.receipts) {
    let h: ReturnType<typeof parseProtectedHeaders>;
    try { h = parseProtectedHeaders(parseCoseSign1(r).protectedHeaders); } catch { return "a receipt does not parse"; }
    if (lastCounter === null) { if (expected.counter !== null && h.counter <= expected.counter) return "first receipt counter not above the head"; }
    else if (h.counter !== lastCounter + 1n) return "receipt counters not consecutive";
    if (!same(h.prevHash ?? null, prev)) return "receipt prev_hash does not link to the head before it";
    if (verifyReceipt !== undefined) { let ok = false; try { ok = verifyReceipt(Uint8Array.from(r)) === true; } catch { ok = false; } if (!ok) return "a receipt failed verifyReceipt"; }
    prev = receiptContentHash(r); lastCounter = h.counter;
  }
  if (lastCounter !== next.counter) return "record counter is not the last receipt's counter";
  if (!same(prev, next.headHash)) return "record head hash is not the last receipt's content hash";
  const c = next.intent;
  if (c !== undefined) {
    let ih: ReturnType<typeof parseProtectedHeaders>;
    try { ih = parseProtectedHeaders(parseCoseSign1(c.intent).protectedHeaders); } catch { return "the claim's intent does not parse"; }
    if (ih.counter !== c.counter || !same(ih.nonce, c.nonce)) return "the claim's counter or nonce differs from its intent";
    if (!same(ih.prevHash ?? null, c.expected.headHash)) return "the claim's intent does not link to the claim's expected head";
    if (!same(receiptContentHash(c.intent), c.headHash)) return "the claim's head hash is not its intent's content hash";
  }
  return null;
}
/** The compare-and-swap rules, shared by commit and by replay at open. Returns null when the commit applies, else the reason. */
function refusal(st: State, streamId: string, expected: FileJournalHead, next: FileJournalCommit): string | null {
  const h = st.heads.get(streamId);
  const cc = h === undefined ? null : h.counter, ch = h === undefined ? null : h.headHash;
  if (cc !== expected.counter || !same(ch, expected.headHash)) return "stream head moved";
  if (cc !== null && next.counter <= cc) return "counter not above head";
  const c = next.intent;
  if (c !== undefined) {
    const ih = st.intents.get(c.scope);
    const ic = ih === undefined ? null : ih.counter, ihh = ih === undefined ? null : ih.headHash;
    if (ic !== c.expected.counter || !same(ihh, c.expected.headHash)) return "intent head moved";
    if (ic !== null && c.counter <= ic) return "intent counter not above head";
    if (ih !== undefined && ih.nonces.has(hex(c.nonce))) return "nonce seen";
    if (st.index.has(hex(c.idempotencyKey))) return "idempotency key known";
  }
  return null;
}
function apply(st: State, streamId: string, next: FileJournalCommit): void {
  st.heads.set(streamId, { counter: next.counter, headHash: Uint8Array.from(next.headHash) });
  const kept = st.archive.get(streamId) ?? [];
  for (const r of next.receipts) kept.push(Uint8Array.from(r));
  st.archive.set(streamId, kept);
  const c = next.intent;
  if (c !== undefined) {
    const ih = st.intents.get(c.scope);
    const nonces = ih === undefined ? new Set<string>() : ih.nonces;
    nonces.add(hex(c.nonce));
    st.intents.set(c.scope, { counter: c.counter, headHash: Uint8Array.from(c.headHash), nonces });
    st.index.add(hex(c.idempotencyKey));
  }
}

// ---- record encoding (canonical CBOR map; every field required and typed on decode) ----
const headCbor = (h: FileJournalHead): CborValue => [h.counter === null ? null : h.counter, h.headHash === null ? null : Uint8Array.from(h.headHash)];
function encodeRecord(streamId: string, expected: FileJournalHead, next: FileJournalCommit): Uint8Array {
  const c = next.intent;
  const m = new Map<string, CborValue>([
    ["v", 1], ["s", streamId], ["e", headCbor(expected)], ["c", next.counter], ["h", Uint8Array.from(next.headHash)],
    ["r", next.receipts.map((r) => Uint8Array.from(r))],
    ["i", c === undefined ? null : new Map<string, CborValue>([["s", c.scope], ["e", headCbor(c.expected)], ["c", c.counter],
      ["n", Uint8Array.from(c.nonce)], ["h", Uint8Array.from(c.headHash)], ["k", Uint8Array.from(c.idempotencyKey)], ["x", Uint8Array.from(c.intent)]])],
  ]);
  return cborEncodeDeterministic(m);
}
const isBig = (v: unknown): v is bigint => typeof v === "bigint" || (typeof v === "number" && Number.isSafeInteger(v));
const big = (v: unknown): bigint => (typeof v === "bigint" ? v : BigInt(v as number));
function decodeHead(v: unknown): FileJournalHead {
  if (!Array.isArray(v) || v.length !== 2) throw new GateJournalFileError("record head malformed");
  const [c, h] = v as unknown[];
  if (!((c === null && h === null) || (isBig(c) && h instanceof Uint8Array))) throw new GateJournalFileError("record head malformed");
  return { counter: c === null ? null : big(c), headHash: h === null ? null : (h as Uint8Array) };
}
function decodeRecord(payload: Uint8Array): { streamId: string; expected: FileJournalHead; next: FileJournalCommit } {
  const m = cborDecode(payload);
  if (!(m instanceof Map) || m.get("v") !== 1) throw new GateJournalFileError("record version unknown");
  const s = m.get("s"), c = m.get("c"), h = m.get("h"), r = m.get("r"), i = m.get("i");
  if (typeof s !== "string" || !isBig(c) || !(h instanceof Uint8Array) || !Array.isArray(r) || !r.every((x) => x instanceof Uint8Array)) throw new GateJournalFileError("record malformed");
  let intent: FileJournalIntentClaim | undefined;
  if (i !== null) {
    if (!(i instanceof Map)) throw new GateJournalFileError("record claim malformed");
    const is = i.get("s"), ic = i.get("c"), n = i.get("n"), ih = i.get("h"), k = i.get("k"), x = i.get("x");
    if (typeof is !== "string" || !isBig(ic) || !(n instanceof Uint8Array) || !(ih instanceof Uint8Array) || !(k instanceof Uint8Array) || !(x instanceof Uint8Array)) throw new GateJournalFileError("record claim malformed");
    intent = { scope: is, expected: decodeHead(i.get("e")), counter: big(ic), nonce: n, headHash: ih, idempotencyKey: k, intent: x };
  }
  const next: FileJournalCommit = intent === undefined ? { counter: big(c), headHash: h, receipts: r as Uint8Array[] } : { counter: big(c), headHash: h, receipts: r as Uint8Array[], intent };
  return { streamId: s, expected: decodeHead(m.get("e")), next };
}
function frame(payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(HEADER + payload.length + 32);
  out.set(MAGIC, 0);
  new DataView(out.buffer).setUint32(4, payload.length, false);
  out.set(sha256(out.subarray(0, 8)).subarray(0, 8), 8);
  out.set(payload, HEADER);
  out.set(sha256(payload), HEADER + payload.length);
  return out;
}

// ---- lock (never reclaimed automatically) ----
// FORWARD NOTE (45, re-review of 1380869): if automatic reclamation ever returns, rename-then-link is safe only if a process whose
// link fails after a successful rename treats itself as NOT holding the lock and aborts; without that abort two processes can both
// believe they acquired it. The fence re-read before each append narrows, but does not close, the window between check and write.
function lockBody(token: string): string { return `${String(PROCESS_PID)}\n${token}\n`; }
function readLock(p: string): { pid: number; token: string } | null {
  let s: string;
  try { s = readFileSync(p, "utf8"); } catch { return null; }
  const [a, t] = s.split("\n");
  const pid = Number(a);
  if (!Number.isInteger(pid) || pid <= 0 || t === undefined || t === "") return null;
  return { pid, token: t };
}
let sequence = 0;
/** A fresh temporary file next to `base`: (pid, per-process sequence), created exclusively. */
function openFresh(base: string): { path: string; fd: number } {
  for (let i = 0; i < 1000; i++) {
    const path = `${base}.${String(PROCESS_PID)}.${String(++sequence)}`;
    try { return { path, fd: openSync(path, "wx") }; } catch (e) { if (errCode(e) !== "EEXIST") throw e; }
  }
  throw new GateJournalFileError("no free temporary name");
}
/** Write `body` to `p` atomically and durably: temp file, fsync, rename, directory fsync. */
function writeAtomic(dir: string, p: string, body: string, faults: FileGateJournalOptions["testFaults"]): void {
  const { path: tmp, fd } = openFresh(`${p}.tmp`);
  try { writeSync(fd, body); fsyncSync(fd); } finally { closeSync(fd); }
  renameSync(tmp, p);
  fsyncDir(dir, faults?.failDirectoryFsync === true);
}
/** The persisted open counter (45 on c9eeb3f: a recycled pid must never repeat a token): read, +1, written durably. */
function nextOpenNumber(dir: string, faults: FileGateJournalOptions["testFaults"]): string {
  const p = join(dir, "journal.opens");
  let n = 0n;
  try { const t = readFileSync(p, "utf8").trim(); if (!/^\d+$/.test(t)) throw new GateJournalFileError("journal.opens is unreadable (operator action required)"); n = BigInt(t); }
  catch (e) { if (e instanceof GateJournalFileError) throw e; if (errCode(e) !== "ENOENT") throw e; }
  n += 1n;
  writeAtomic(dir, p, `${String(n)}\n`, faults);
  return String(n);
}
function takeLock(dir: string, token: string, isAlive: (pid: number) => boolean, faults: FileGateJournalOptions["testFaults"]): void {
  const lp = join(dir, "journal.lock");
  const { path: tmp, fd } = openFresh(`${lp}.new`);
  try { writeSync(fd, lockBody(token)); fsyncSync(fd); } finally { closeSync(fd); }
  try { linkSync(tmp, lp); }
  catch (e) {
    if (errCode(e) !== "EEXIST") throw new GateJournalFileError(`the lock could not be created (${String(errCode(e))})`);
    const held = readLock(lp);
    if (held === null) throw new GateJournalFileError("the journal lock exists and is unreadable (operator recovery: confirm no process uses this journal, then remove journal.lock)");
    const running = held.pid === PROCESS_PID || isAlive(held.pid);
    throw new GateJournalFileError(running
      ? `the journal is held by process ${String(held.pid)}, which is running (one writer per journal)`
      : `the journal lock is held by process ${String(held.pid)}, which is not running; locks are never reclaimed automatically. Operator recovery: (1) check that no gate or other process using ${dir} is running on THIS host or any other host that mounts it (process ${String(held.pid)} is not running here); (2) only then remove ${lp}; (3) start the gate again. Removing the lock while a writer is alive lets two writers fork the journal.`);
  } finally { try { unlinkSync(tmp); } catch { /* best effort */ } }
  fsyncDir(dir, faults?.failDirectoryFsync === true);
}

/** Open (or create) the durable gate journal in `dir`. Throws GateJournalFileError when it cannot be opened safely. */
export function createFileGateJournal(dir: string, options: FileGateJournalOptions = {}): FileGateJournal {
  const isAlive = options.isAlive ?? defaultIsAlive;
  const faults = options.testFaults, verifyReceipt = options.verifyReceipt;
  IS_WINDOWS = (faults?.platform ?? process.platform) === "win32";
  if (IS_WINDOWS && options.allowUnprovenWindowsDurability !== true) {
    throw new GateJournalFileError("not opened on Windows: the durability of new directory entries is not established there, so this journal is not supported for authoritative operation on Windows (development and tests only: allowUnprovenWindowsDurability)");
  }
  if (typeof verifyReceipt !== "function" && options.skipReceiptVerification !== true) {
    throw new GateJournalFileError("verifyReceipt is required (a check of each receipt's gate signature under the installed gate key); pass skipReceiptVerification only if file permissions alone are to protect the journal");
  }
  mkdirSync(dir, { recursive: true });
  fsyncDir(dirname(dir)); // the journal directory's own name (Chair B3)
  const token = `${String(PROCESS_PID)}-${nextOpenNumber(dir, faults)}`;
  takeLock(dir, token, isAlive, faults);
  const lockPath = join(dir, "journal.lock"), logPath = join(dir, "journal.log"), quarantinePath = join(dir, "journal.quarantine");
  let rolledBack = false;
  const st: State = { heads: new Map(), intents: new Map(), index: new Set(), archive: new Map() };
  let fd: number;
  try {
    let bytes: Uint8Array;
    try { bytes = readFileSync(logPath); } catch (e) { if (errCode(e) !== "ENOENT") throw e; bytes = new Uint8Array(0); }
    let off = 0;
    const ambiguousTail = (at: number, what: string): boolean => {
      // Damage that cannot tell a torn write from damage to an ACKNOWLEDGED commit: refused unless the operator rolls it back.
      if (options.rollBackDamagedLastRecord === true) { rolledBack = true; return true; }
      throw new GateJournalFileError(`the last record (byte ${String(at)}) is damaged (${what}); it may be an acknowledged commit, so the journal is not opened (operator: establish it was never acknowledged, then reopen with rollBackDamagedLastRecord, which ROLLS BACK the gate by that record)`);
    };
    while (off < bytes.length) {
      if (bytes.length - off < HEADER) break; // a header shorter than a header: a torn write (an acknowledged record is fully on disk)
      if (!MAGIC.every((v, i) => bytes[off + i] === v)) throw new GateJournalFileError(`damaged record at byte ${String(off)} (bad magic)`);
      const headerOk = same(sha256(bytes.subarray(off, off + 8)).subarray(0, 8), bytes.subarray(off + 8, off + HEADER));
      if (!headerOk) {
        // Chair B2: a damaged length must never pass for an incomplete tail
        if (ambiguousTail(off, "record header digest")) break;
      }
      const len = new DataView(bytes.buffer, bytes.byteOffset + off + 4, 4).getUint32(0, false);
      if (len > MAX_RECORD) throw new GateJournalFileError(`damaged record at byte ${String(off)} (length)`);
      const end = off + HEADER + len + 32;
      if (end > bytes.length) break; // header intact, body short: a torn write, never acknowledged (the body is fsynced before ack)
      const payload = bytes.subarray(off + HEADER, off + HEADER + len);
      if (!same(sha256(payload), bytes.subarray(off + HEADER + len, end))) {
        if (end !== bytes.length) throw new GateJournalFileError(`damaged record at byte ${String(off)} followed by more records`);
        if (ambiguousTail(off, "payload digest")) break;
      }
      let rec: ReturnType<typeof decodeRecord>;
      try { rec = decodeRecord(payload); } catch (e) { throw new GateJournalFileError(`record at byte ${String(off)} does not decode (${e instanceof Error ? e.message : String(e)})`); }
      const bad = inconsistency(rec.expected, rec.next, verifyReceipt);
      if (bad !== null) throw new GateJournalFileError(`record at byte ${String(off)} is inconsistent (${bad})`);
      const why = refusal(st, rec.streamId, rec.expected, rec.next);
      if (why !== null) throw new GateJournalFileError(`record at byte ${String(off)} breaks the journal rules (${why})`);
      apply(st, rec.streamId, rec.next);
      off = end;
    }
    if (rolledBack) {
      // Chair B1 (re-reviews of 1380869 and 2b5c0bd): a rollback may discard an acknowledged commit, so issuing again at the
      // discarded position could fork the gate. The QUARANTINE is made durable BEFORE the destructive cut (a crash between them
      // leaves a quarantined, uncut journal, never a cut, unquarantined one): reads work, commits are refused, for good.
      writeAtomic(dir, quarantinePath, `rolled back at byte ${String(off)}; the record after it was discarded\n`, faults);
      if (faults?.crashAfterQuarantine === true) throw new GateJournalFileError("injected crash after the quarantine write, before the cut");
    }
    // Cut the torn tail (or the rolled-back record) before anything is appended. CI-FIX-2 (owner-approved): the cut goes through
    // its own "r+" descriptor, because Windows refuses ftruncate on an append-mode ("a+") handle (EPERM); same cut and fsync order.
    if (off < bytes.length) { const tfd = openSync(logPath, "r+"); try { ftruncateSync(tfd, off); fsyncSync(tfd); } finally { closeSync(tfd); } }
    fd = openSync(logPath, "a+");
    fsyncDir(dir, faults?.failDirectoryFsync === true); // the log's name is durable before any commit is acknowledged (Chair B3)
  } catch (e) {
    try { unlinkSync(lockPath); } catch { /* best effort */ }
    if (e instanceof GateJournalFileError) throw e;
    throw new GateJournalFileError(`could not be opened: ${e instanceof Error ? e.message : String(e)}`);
  }
  let quarantined = false;
  try { readFileSync(quarantinePath); quarantined = true; } catch (e) { if (errCode(e) !== "ENOENT") quarantined = true; }
  let closed = false, poisoned = false;
  const usable = (): void => {
    if (closed) throw new GateJournalFileError("closed");
    if (poisoned) throw new GateJournalFileError("a commit's outcome is uncertain (write or fsync failed); reopen the journal to resolve it from the file");
  };
  const copyHead = (h: { counter: bigint; headHash: Uint8Array } | undefined): FileJournalHead =>
    Object.freeze(h === undefined ? { counter: null, headHash: null } : { counter: h.counter, headHash: Uint8Array.from(h.headHash) });
  return Object.freeze({
    nonAuthoritative: (IS_WINDOWS && options.allowUnprovenWindowsDurability === true) || options.skipReceiptVerification === true,
    head: (streamId: string): FileJournalHead => { usable(); return copyHead(st.heads.get(streamId)); },
    intentHead: (scope: string): FileJournalHead => { usable(); return copyHead(st.intents.get(scope)); },
    nonceSeen: (scope: string, nonce: Uint8Array): boolean => { usable(); return st.intents.get(scope)?.nonces.has(hex(nonce)) === true; },
    committed: (key: Uint8Array): boolean => { usable(); return st.index.has(hex(key)); },
    commit: (streamId: string, expected: FileJournalHead, next: FileJournalCommit): boolean => {
      usable();
      if (quarantined) throw new GateJournalFileError("commit refused: this journal is QUARANTINED after an operator rollback (journal.quarantine); issuing again could fork the gate. Recovery: a new journal directory AND a new gate stream id (or a new signing key), with the rollback recorded. A new directory with the SAME stream id and key restarts at counter 0 and re-issues positions this journal already used: a fork no journal can detect");
      const bad = inconsistency(expected, next, verifyReceipt);
      if (bad !== null) throw new GateJournalFileError(`commit refused: inconsistent (${bad}); nothing was written`);
      if (refusal(st, streamId, expected, next) !== null) return false;
      const record = frame(encodeRecord(streamId, expected, next)); // encoded from the caller's values once; later mutation is moot
      const held = readLock(lockPath);
      if (held === null || held.token !== token) { poisoned = true; throw new GateJournalFileError("the journal lock is no longer ours (fenced); nothing was written"); }
      try {
        let w = 0;
        while (w < record.length) w += writeSync(fd, record, w, record.length - w);
        if (faults?.failCommitFsync === true) throw new Error("fsync failed (injected)");
        fsyncSync(fd);
      } catch (e) {
        poisoned = true;
        throw new GateJournalFileError(`commit outcome uncertain: ${e instanceof Error ? e.message : String(e)}`);
      }
      apply(st, streamId, decodeRecord(record.subarray(HEADER, record.length - 32)).next); // apply exactly what was written
      return true;
    },
    history: (streamId: string): Uint8Array[] => { usable(); return (st.archive.get(streamId) ?? []).map((r) => Uint8Array.from(r)); },
    close: (): void => {
      if (closed) return;
      closed = true;
      try { closeSync(fd); } catch { /* best effort */ }
      const held = readLock(lockPath);
      if (held !== null && held.token === token) { try { unlinkSync(lockPath); fsyncDir(dir); } catch { /* best effort */ } }
    },
  });
}
