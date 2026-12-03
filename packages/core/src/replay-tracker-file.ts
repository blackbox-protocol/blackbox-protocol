// SPDX-License-Identifier: Apache-2.0
// File-backed replay tracker — durable across process restarts.
//
// Conforms to the synchronous `ReplayTracker` contract from
// `./types.ts` and shares replay-rejection semantics with the
// reference in-memory tracker in `./replay-tracker.ts`. Persists
// tracker state at a caller-supplied path using:
//
//   1. atomic write-temp-then-rename;
//   2. fsync on the temporary file before rename;
//   3. fsync on the containing directory after rename (POSIX);
//   4. a sibling lock file for cross-process serialization, created
//      ATOMICALLY WITH ITS CONTENT (pid, timestamp, random token): the
//      content is written to a unique temp file, fsynced, and published with
//      `linkSync(temp, lock)` (EEXIST when held), so a crash can never leave an
//      empty lock behind;
//   5. dead-holder recovery by PID liveness ONLY (`process.kill(pid, 0)`):
//      a lock is reclaimed only when its holder is positively dead. There is
//      NO age-based stealing and an unreadable / empty / corrupt lock is never
//      reclaimed (R3: a live but slow holder must never lose its lock);
//   6. token fencing: just before publishing the state file the holder
//      re-reads the lock and aborts (no accept) if the token is not its own;
//   7. a FIFO ticket queue (`${path}.q.*`, real filesystem only) so waiters
//      are served in arrival order and cannot starve behind a busy writer;
//      the queue is a LIVENESS aid only, the lock file remains the safety
//      primitive;
//   8. a wall-clock deadline (`lockDeadlineMs`): a waiter that cannot get its
//      turn returns `{ accepted: false, reason: "REPLAY_TRACKER_UNAVAILABLE" }`
//      and never accepts.
//
// Cross-platform limitations:
//   - Directory fsync is a POSIX semantic. On Windows, opening a
//     directory for fsync is not supported; the directory-fsync
//     step is treated as best-effort and skipped silently on error.
//     The atomic rename remains the primary durability guarantee.
//   - PID reuse: `process.kill(pid, 0)` cannot distinguish a
//     previous holder's PID being recycled. A dead holder whose PID was
//     recycled by an unrelated live process keeps the lock held until that
//     process exits; waiters then end at the deadline with a clean
//     REPLAY_TRACKER_UNAVAILABLE rather than ever stealing a lock by age.
//   - Residual window: a holder paused between the fencing re-read and the
//     publish rename (one syscall) while another process reclaims a lock it
//     wrongly judged dead cannot be excluded by this protocol.
//   - Windows: no directory fsync, so an acknowledged accept survives a
//     process crash but is not guaranteed to survive power loss.
//
// This module imports `node:fs` and `node:path` directly. It is NOT
// re-exported from `./index.ts` to preserve the browser-bundle
// contract for `@blackbox/core` (the main entry must remain free of
// `node:*` imports). Callers import this module via the dedicated
// subpath export `@blackbox/core/replay-tracker-file`.
//
// Production deployments needing cross-host coordination must still
// supply a distributed `ReplayTracker` implementation; this module
// provides local-machine durability and local-process coordination
// only.

import { randomBytes } from "node:crypto";
import {
  closeSync,
  existsSync,
  fsyncSync,
  linkSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { basename as pathBasename, dirname as pathDirname } from "node:path";

import { encodeReplayScope, serializeReplayScope } from "./replay-tracker.ts";
import { isVersionInRange } from "./version-range.ts";
import { sealReplayTracker, trackerPrototype, weakMapGet, weakMapSet } from "./replay-tracker-seal.ts";
import type { RecordReplayAttempt } from "./replay-tracker-seal.ts";
import type {
  ReplayRejectionCode,
  ReplayScope,
  ReplayTracker,
} from "./types.ts";
// Constants + trivial path helpers live in a module with no supported package
// subpath so that `_INTERNALS` is not a runtime export of the supported
// "@blackbox/core/replay-tracker-file" entrypoint (physical presence != API).
import {
  DEFAULT_LOCK_DEADLINE_MS,
  DEFAULT_LOCK_RETRY_DELAY_MS,
  LEGACY_STATE_FILE_VERSION,
  lockPath,
  STATE_FILE_VERSION,
  tmpPath,
} from "./replay-tracker-file-internals.ts";

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

export interface FileBackedReplayTrackerOptions {
  /**
   * Legacy attempt cap: when supplied, acquisition throws after this many
   * FAILED lock-open attempts. When omitted (default) only `lockDeadlineMs`
   * bounds the wait.
   */
  readonly maxLockRetries?: number;
  /**
   * Base delay between lock/turn polls, in milliseconds (each poll sleeps a
   * jittered 1..min(base, 5) ms; 0 disables sleeping). Default 10 ms.
   */
  readonly lockRetryDelayMs?: number;
  /**
   * DEPRECATED, ignored since R3. Locks are never reclaimed by age; only a
   * positively dead holder (PID not alive) releases a lock.
   */
  readonly staleLockThresholdMs?: number;
  /**
   * Wall-clock deadline (ms) for obtaining the lock, measured with the real
   * clock. On expiry the tracker returns
   * `{ accepted: false, reason: "REPLAY_TRACKER_UNAVAILABLE" }` (never
   * accepts, never throws). Default 60,000 ms.
   */
  readonly lockDeadlineMs?: number;
  /**
   * @internal filesystem injection for tests. Replaces the default
   * `node:fs` calls used by this tracker. Production callers must
   * not supply this option. Stripped from emitted declarations; not
   * part of the public API surface.
   */
  readonly _fs?: FsLike;
  /**
   * @internal time source injection for tests. Replaces `Date.now()`.
   * Production callers must not supply this option. Stripped from
   * emitted declarations; not part of the public API surface.
   */
  readonly _now?: () => number;
  /**
   * @internal liveness predicate injection for tests. Replaces
   * `process.kill(pid, 0)`. Production callers must not supply this
   * option. Stripped from emitted declarations; not part of the
   * public API surface.
   */
  readonly _isAlive?: (pid: number) => boolean;
}

/**
 * Error raised by the file-backed replay tracker for unrecoverable
 * filesystem-side failures (corrupted state, malformed JSON, unsafe
 * truncation, unrecoverable lock contention). The tracker never
 * silently treats an unsafe state as empty.
 */
export class FileBackedReplayTrackerError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "FileBackedReplayTrackerError";
  }
}

// ---------------------------------------------------------------------------
// Internal types
// ---------------------------------------------------------------------------

interface PersistentState {
  readonly version: number;
  readonly scopes: ReadonlyArray<PersistentScope>;
  /** CONTINUOUS-1 Phase 4 (version 2): legacy records whose scope cannot be determined uniquely, kept as they were. */
  readonly unmigratable?: ReadonlyArray<PersistentScope>;
}

interface PersistentScope {
  readonly key: string;
  readonly nonces: ReadonlyArray<string>;
  readonly maxCounter: string | null;
}

interface ScopeState {
  seenNonces: Set<string>;
  maxCounter: bigint | null;
}

/**
 * @internal Filesystem facade. Defaults to `node:fs`. Tests inject a mock that
 * simulates atomic operations and crash points. This is a test/implementation
 * seam, NOT public configuration: it is stripped from emitted declarations and
 * is not part of the public API surface.
 */
export interface FsLike {
  existsSync(p: string): boolean;
  readFileSync(p: string, encoding: "utf8"): string;
  writeFileSync(p: string, data: string): void;
  openSync(p: string, flags: string): number;
  writeSync(fd: number, data: string): number;
  fsyncSync(fd: number): void;
  closeSync(fd: number): void;
  unlinkSync(p: string): void;
  renameSync(from: string, to: string): void;
  mkdirSync(p: string, opts: { recursive: true }): void;
  /** Optional: atomic exclusive publish (hard link). Absent in mocks => legacy "wx" lock creation. */
  linkSync?(existing: string, newPath: string): void;
  /** Optional: directory listing. Absent in mocks => the FIFO queue is disabled. */
  readdirSync?(p: string): string[];
}

// GREEN-12 Item 2 (C11-b): every node:* function and realm global the approved tracker calls is read ONCE, here, at module load.
// A later rewrite (for example `require("fs").readFileSync = f` followed by `module.syncBuiltinESMExports()`, or
// `globalThis.JSON = ...`) cannot change what an approved tracker runs. The facade object is module-private and frozen.
const FS_EXISTS = existsSync;
const FS_READ = readFileSync;
const FS_WRITE = writeFileSync;
const FS_OPEN = openSync;
const FS_WRITE_FD = writeSync;
const FS_FSYNC = fsyncSync;
const FS_CLOSE = closeSync;
const FS_UNLINK = unlinkSync;
const FS_RENAME = renameSync;
const FS_MKDIR = mkdirSync;
const FS_LINK = linkSync;
const FS_READDIR = readdirSync;
const RANDOM_BYTES = randomBytes;
const basename = pathBasename;
const dirname = pathDirname;
const DATE_NOW = Date.now;
const PROCESS_PID = process.pid;
const PROCESS_KILL = process.kill.bind(process);
const JSON_PARSE = JSON.parse;
const JSON_STRINGIFY = JSON.stringify;
const BIGINT = BigInt;
const MAP_CTOR = Map;
const SET_CTOR = Set;
const MATH_MIN = Math.min;
const MATH_RANDOM = Math.random;
const ATOMICS_WAIT = Atomics.wait;
const ARRAY_IS_ARRAY = Array.isArray;
const INT32_ARRAY = Int32Array;
const SHARED_ARRAY_BUFFER = SharedArrayBuffer;

const DEFAULT_FS: FsLike = Object.freeze({
  existsSync: (p: string) => FS_EXISTS(p),
  readFileSync: (p: string, encoding: "utf8") => FS_READ(p, encoding),
  writeFileSync: (p: string, data: string) => FS_WRITE(p, data),
  openSync: (p: string, flags: string) => FS_OPEN(p, flags),
  writeSync: (fd: number, data: string) => FS_WRITE_FD(fd, data),
  fsyncSync: (fd: number) => FS_FSYNC(fd),
  closeSync: (fd: number) => FS_CLOSE(fd),
  unlinkSync: (p: string) => FS_UNLINK(p),
  renameSync: (from: string, to: string) => FS_RENAME(from, to),
  mkdirSync: (p: string, opts: { recursive: true }) => { FS_MKDIR(p, opts); },
  linkSync: (existing: string, newPath: string) => FS_LINK(existing, newPath),
  readdirSync: (p: string) => FS_READDIR(p),
});

// GREEN-12 Item 2: the registry of file-backed trackers this library constructed through the approved path (no `_fs`, `_now` or
// `_isAlive` injection). Module-private; key = instance identity; value = the implementation captured at construction.
const APPROVED_FILE_BACKED = new WeakMap<object, RecordReplayAttempt>();
const FILE_BACKED_PROTO = /* @__PURE__ */ trackerPrototype("BlackBoxFileBackedReplayTracker");

/**
 * GREEN-12 Item 2: the implementation this library captured when it constructed `tracker` with `createFileBackedReplayTracker`
 * through the approved path, or `undefined` for anything else (an injected-seam tracker, a copy, a Proxy, an impersonator).
 * Read-only: it approves nothing.
 */
export function capturedFileBackedReplayAttempt(tracker: unknown): RecordReplayAttempt | undefined {
  if (typeof tracker !== "object" || tracker === null) return undefined;
  return weakMapGet(APPROVED_FILE_BACKED, tracker);
}

// ---------------------------------------------------------------------------
// Constants (STATE_FILE_VERSION, DEFAULT_*) are imported from
// "./replay-tracker-file-internals.ts" above.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

function bytesToHex(bytes: Uint8Array): string {
  const out: Array<string> = [];
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (b === undefined) throw new Error("undefined byte in nonce");
    out.push(b.toString(16).padStart(2, "0"));
  }
  return out.join("");
}

function defaultIsAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    PROCESS_KILL(pid, 0);
    return true;
  } catch (err) {
    // CAMPAIGN-3 Stage 3 (REPORT-LOCK1 path 2): only ESRCH ("no such process") proves the holder dead. EPERM means the process
    // exists but belongs to another user, and any other error proves nothing, so both count as ALIVE: the lock is not reclaimed
    // and the attempt fails closed at the deadline (REPLAY_TRACKER_UNAVAILABLE) instead of taking a live holder's lock.
    return errCode(err) !== "ESRCH";
  }
}

// A real (blocking, non-spinning) sleep: eight spinning writers used to starve the lock holder of CPU.
let sleepCell: Int32Array | null = null;
function sleepSync(ms: number): void {
  if (ms <= 0) return;
  try {
    sleepCell ??= new INT32_ARRAY(new SHARED_ARRAY_BUFFER(4));
    ATOMICS_WAIT(sleepCell, 0, 0, ms);
  } catch {
    const start = DATE_NOW();
    while (DATE_NOW() - start < ms) {
      /* fallback busy-wait when Atomics.wait is unavailable */
    }
  }
}

function fsyncDirIfPossible(fs: FsLike, dir: string): void {
  // POSIX-only durability strengthener. Windows does not expose
  // directory fsync; calling fsync on a directory fd raises
  // EPERM/ENOSYS/etc. depending on the runtime. The atomic rename
  // remains the primary durability guarantee in either case.
  try {
    const fd = fs.openSync(dir, "r");
    try {
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    /* best-effort */
  }
}

function isScopeList(v: unknown): boolean {
  if (!ARRAY_IS_ARRAY(v)) return false;
  for (const s of v as ReadonlyArray<unknown>) {
    if (typeof s !== "object" || s === null) return false;
    const sv = s as Record<string, unknown>;
    if (typeof sv["key"] !== "string") return false;
    if (!ARRAY_IS_ARRAY(sv["nonces"])) return false;
    for (const n of sv["nonces"] as ReadonlyArray<unknown>) {
      if (typeof n !== "string") return false;
    }
    if (sv["maxCounter"] !== null && typeof sv["maxCounter"] !== "string") return false;
  }
  return true;
}

function isPersistentState(x: unknown): x is PersistentState {
  if (typeof x !== "object" || x === null) return false;
  const o = x as Record<string, unknown>;
  if (typeof o["version"] !== "number") return false;
  if (!isScopeList(o["scopes"])) return false;
  if (o["unmigratable"] !== undefined && !isScopeList(o["unmigratable"])) return false;
  return true;
}

// ---------------------------------------------------------------------------
// CONTINUOUS-1 Phase 4 (C12-C): the versioned, atomic migration of version-1 state. This is a STORED-STATE migration, not a
// receipt format change.
// ---------------------------------------------------------------------------

const isDecimal = (s: string): boolean => {
  if (s.length === 0 || (s.length > 1 && s[0] === "0")) return false;
  for (let i = 0; i < s.length; i++) { const c = s.charCodeAt(i); if (c < 48 || c > 57) return false; }
  return true;
};

/**
 * Every (issuerId, keyVersion, streamId) whose version-1 key `${issuerId}:${keyVersion}|${streamId}` equals `key`: a split at a
 * ':' before a '|', a non-empty issuerId, and a keyVersion in canonical decimal inside the shared version domain. The streamId may
 * be anything (an empty one included), so the count is never understated.
 */
function legacyDecompositions(key: string): Array<ReplayScope> {
  const out: Array<ReplayScope> = [];
  for (let i = 1; i < key.length; i++) {
    if (key[i] !== ":") continue;
    for (let j = i + 1; j < key.length; j++) {
      if (key[j] !== "|") continue;
      const kv = key.slice(i + 1, j);
      if (!isDecimal(kv) || !isVersionInRange(Number(kv))) continue;
      out.push({ issuerKeyId: { issuerId: key.slice(0, i), keyVersion: Number(kv) }, streamId: key.slice(j + 1) });
    }
  }
  return out;
}

/**
 * Version 1 -> version 2, in memory. A record whose original tuple is determined uniquely is re-keyed by encodeReplayScope with its
 * nonces and counter unchanged. A record with zero or several possible tuples is NOT guessed, NOT dropped and NOT carried forward
 * under a new key: it is kept, unchanged, in `unmigratable`, and every scope whose legacy key equals it fails closed.
 */
function migrateV1(state: PersistentState): PersistentState {
  const scopes: Array<PersistentScope> = [];
  const unmigratable: Array<PersistentScope> = [];
  const seen = new SET_CTOR<string>();
  for (const s of state.scopes) {
    const d = legacyDecompositions(s.key);
    const newKey = d.length === 1 ? encodeReplayScope(d[0] as ReplayScope) : null;
    if (newKey === null || seen.has(newKey)) { unmigratable.push(s); continue; }
    seen.add(newKey);
    scopes.push({ key: newKey, nonces: s.nonces, maxCounter: s.maxCounter });
  }
  return { version: STATE_FILE_VERSION, scopes, unmigratable };
}

/** The state at `p` in version-2 form, and whether it was read as version 1 (and so must be published before any decision). */
function loadState(fs: FsLike, p: string): { state: PersistentState; migrated: boolean } {
  const raw = loadRawState(fs, p);
  if (raw.version === LEGACY_STATE_FILE_VERSION) return { state: migrateV1(raw), migrated: true };
  return { state: { version: raw.version, scopes: raw.scopes, unmigratable: raw.unmigratable ?? [] }, migrated: false };
}

function loadRawState(fs: FsLike, p: string): PersistentState {
  if (!fs.existsSync(p)) {
    return { version: STATE_FILE_VERSION, scopes: [], unmigratable: [] };
  }
  let text: string;
  try {
    text = fs.readFileSync(p, "utf8");
  } catch (err) {
    throw new FileBackedReplayTrackerError(
      `failed to read tracker state at ${p}: ${(err as Error).message}`,
    );
  }
  if (text.length === 0) {
    throw new FileBackedReplayTrackerError(
      `tracker state at ${p} is empty (possible truncation)`,
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON_PARSE(text);
  } catch {
    throw new FileBackedReplayTrackerError(
      `tracker state at ${p} is not valid JSON`,
    );
  }
  if (!isPersistentState(parsed)) {
    throw new FileBackedReplayTrackerError(`tracker state at ${p} is malformed`);
  }
  if (parsed.version !== STATE_FILE_VERSION && parsed.version !== LEGACY_STATE_FILE_VERSION) {
    throw new FileBackedReplayTrackerError(
      `tracker state at ${p} has unsupported version ${String(parsed.version)}; expected ${String(STATE_FILE_VERSION)}`,
    );
  }
  return parsed;
}

function stateToMap(state: PersistentState): Map<string, ScopeState> {
  const m = new MAP_CTOR<string, ScopeState>();
  for (const s of state.scopes) {
    m.set(s.key, {
      seenNonces: new SET_CTOR<string>(s.nonces),
      maxCounter: s.maxCounter === null ? null : BIGINT(s.maxCounter),
    });
  }
  return m;
}

function mapToState(m: Map<string, ScopeState>, unmigratable: ReadonlyArray<PersistentScope>): PersistentState {
  const keys = [...m.keys()].sort();
  const scopes: Array<PersistentScope> = [];
  for (const key of keys) {
    const v = m.get(key) as ScopeState;
    scopes.push({
      key,
      nonces: [...v.seenNonces].sort(),
      maxCounter: v.maxCounter === null ? null : v.maxCounter.toString(),
    });
  }
  return { version: STATE_FILE_VERSION, scopes, unmigratable };
}

function saveState(
  fs: FsLike,
  p: string,
  state: PersistentState,
  beforePublish?: () => void,
): void {
  const dir = dirname(p);
  try {
    fs.mkdirSync(dir, { recursive: true });
  } catch {
    /* mkdir is racy across processes; ignore EEXIST and similar */
  }
  // Sweep any stale temp left by a prior crashed write.
  if (fs.existsSync(tmpPath(p))) {
    try {
      fs.unlinkSync(tmpPath(p));
    } catch {
      /* tolerated; we will recreate it below */
    }
  }
  const text = JSON_STRINGIFY(state);
  const fd = fs.openSync(tmpPath(p), "wx");
  try {
    fs.writeSync(fd, text);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  if (beforePublish !== undefined) {
    try {
      // Fencing: abort before publishing if the lock is no longer ours.
      beforePublish();
    } catch (err) {
      try {
        fs.unlinkSync(tmpPath(p));
      } catch {
        /* best effort */
      }
      throw err;
    }
  }
  renameWithRetry(fs, tmpPath(p), p);
  fsyncDirIfPossible(fs, dir);
}

// Windows can refuse a rename onto a target that another process has open
// for a moment (EPERM / EBUSY / EACCES). Retry a bounded number of times;
// any other error, or exhaustion, propagates unchanged.
const RENAME_RETRIES = 50;
const RENAME_RETRY_DELAY_MS = 10;
function renameWithRetry(fs: FsLike, from: string, to: string): void {
  for (let attempt = 0; ; attempt++) {
    try {
      fs.renameSync(from, to);
      return;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      const busy = code === "EPERM" || code === "EBUSY" || code === "EACCES";
      if (!busy || attempt >= RENAME_RETRIES) throw err;
      sleepSync(RENAME_RETRY_DELAY_MS);
    }
  }
}

interface LockHandle {
  readonly token: string;
}

function randomToken(): string {
  return RANDOM_BYTES(8).toString("hex");
}

interface ParsedLock {
  readonly pid: number;
  readonly token: string | null;
}

/**
 * Parse a lock file. Returns null for an empty, partial or non-numeric lock
 * ("unreadable"): such a lock is NEVER reclaimed, waiters keep waiting until
 * their deadline.
 */
function parseLock(contents: string): ParsedLock | null {
  if (contents.length === 0) return null;
  const parts = contents.split("\n");
  if (parts.length < 3) return null;
  const a = (parts[0] ?? "").trim();
  const b = (parts[1] ?? "").trim();
  if (a === "" || b === "") return null;
  const pid = Number(a);
  const ts = Number(b);
  if (!Number.isFinite(pid) || !Number.isFinite(ts)) return null;
  const tok = parts[2] ?? "";
  return { pid, token: tok === "" ? null : tok };
}

/** True only when the holder is positively dead: invalid pid, or pid not alive. */
function holderIsDead(info: ParsedLock, isAlive: (pid: number) => boolean): boolean {
  if (!Number.isInteger(info.pid) || info.pid <= 0) return true;
  return !isAlive(info.pid);
}

function errCode(err: unknown): string | undefined {
  return (err as NodeJS.ErrnoException | undefined)?.code;
}

function isContention(code: string | undefined): boolean {
  return code === "EEXIST" || code === "EPERM" || code === "EACCES" || code === "EBUSY";
}

function lockContent(now: () => number, token: string): string {
  return `${String(PROCESS_PID)}\n${String(now())}\n${token}\n`;
}

/**
 * Create the lock WITH its content atomically: unique temp file, fsync, then
 * `linkSync(temp, lock)` (EEXIST when held), then unlink the temp. Mocks without
 * `linkSync` use the legacy "wx" create + write.
 */
function createLock(fs: FsLike, p: string, content: string, linkUsable: { ok: boolean }): void {
  const lp = lockPath(p);
  if (fs.linkSync !== undefined && linkUsable.ok) {
    const tmp = `${lp}.new.${String(PROCESS_PID)}.${randomToken()}`;
    const fd = fs.openSync(tmp, "wx");
    try {
      fs.writeSync(fd, content);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    try {
      fs.linkSync(tmp, lp);
    } catch (err) {
      const c = errCode(err);
      if (c === "ENOSYS" || c === "ENOTSUP" || c === "EOPNOTSUPP" || c === "EXDEV" || c === "EMLINK") {
        linkUsable.ok = false; // this filesystem has no hard links: fall back to legacy creation
      }
      throw err;
    } finally {
      try {
        fs.unlinkSync(tmp);
      } catch {
        /* best effort */
      }
    }
    return;
  }
  const fd = fs.openSync(lp, "wx");
  try {
    fs.writeSync(fd, content);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

/** Take over a lock whose holder is dead: atomic rename, then verify we moved what we judged. */
function reclaimDeadLock(fs: FsLike, p: string, seen: string): void {
  const stale = `${lockPath(p)}.stale.${String(PROCESS_PID)}.${randomToken()}`;
  try {
    fs.renameSync(lockPath(p), stale);
  } catch {
    return; // somebody else reclaimed or released it first
  }
  let moved = "";
  try {
    moved = fs.readFileSync(stale, "utf8");
  } catch {
    /* unreadable: nothing to compare */
  }
  if (moved !== seen && fs.linkSync !== undefined) {
    // We moved a lock that is not the one judged dead: restore it if the name is still free.
    // If it is not, that holder's fencing check aborts its publish (it never accepts).
    try {
      fs.linkSync(stale, lockPath(p));
    } catch {
      /* new lock already present */
    }
  }
  try {
    fs.unlinkSync(stale);
  } catch {
    /* best effort */
  }
}

function ticketPrefix(p: string): string {
  return `${basename(p)}.q.`;
}

function ticketPid(name: string, prefix: string): number {
  const rest = name.slice(prefix.length).split(".");
  return Number(rest[1]);
}

function listTickets(fs: FsLike, p: string): string[] {
  try {
    const prefix = ticketPrefix(p);
    return (fs.readdirSync as (d: string) => string[])(dirname(p))
      .filter((n) => n.startsWith(prefix))
      .sort();
  } catch {
    return [];
  }
}

function takeTicket(fs: FsLike, p: string): string | null {
  const prefix = ticketPrefix(p);
  let maxSeq = 0;
  for (const t of listTickets(fs, p)) {
    const seq = Number(t.slice(prefix.length).split(".")[0]);
    if (Number.isFinite(seq) && seq > maxSeq) maxSeq = seq;
  }
  const name = `${prefix}${String(maxSeq + 1).padStart(12, "0")}.${String(PROCESS_PID)}.${randomToken()}`;
  try {
    // identity lives in the file NAME, so creation is atomic: no empty/partial ticket can exist
    const fd = fs.openSync(`${dirname(p)}/${name}`, "wx");
    fs.closeSync(fd);
    return name;
  } catch {
    return null; // queue unavailable: fall back to plain lock polling
  }
}

function removeTicket(fs: FsLike, p: string, name: string): void {
  try {
    fs.unlinkSync(`${dirname(p)}/${name}`);
  } catch {
    /* best effort */
  }
}

/** Is `mine` first among LIVE tickets? Tickets of dead PIDs are pruned (a crashed waiter or holder). */
function isMyTurn(
  fs: FsLike,
  p: string,
  mine: string,
  isAlive: (pid: number) => boolean,
): "turn" | "wait" | "lost" {
  const prefix = ticketPrefix(p);
  const tickets = listTickets(fs, p);
  if (!tickets.includes(mine)) return "lost";
  for (const t of tickets) {
    if (t === mine) return "turn";
    const pid = ticketPid(t, prefix);
    if (Number.isInteger(pid) && pid > 0 && (pid === PROCESS_PID || isAlive(pid))) return "wait";
    removeTicket(fs, p, t); // positively dead owner (or invalid pid): prune and keep looking
  }
  return "lost";
}

/** Remove temp files (`.lock.new.*`, `.lock.stale.*`) left by processes that are positively dead. */
function sweepDeadTemps(fs: FsLike, p: string, isAlive: (pid: number) => boolean): void {
  try {
    const base = basename(lockPath(p));
    const prefixes = [`${base}.new.`, `${base}.stale.`];
    for (const n of (fs.readdirSync as (d: string) => string[])(dirname(p))) {
      const pre = prefixes.find((x) => n.startsWith(x));
      if (pre === undefined) continue;
      const pid = Number(n.slice(pre.length).split(".")[0]);
      if (Number.isInteger(pid) && pid > 0 && pid !== PROCESS_PID && !isAlive(pid)) {
        try {
          fs.unlinkSync(`${dirname(p)}/${n}`);
        } catch {
          /* best effort */
        }
      }
    }
  } catch {
    /* best effort */
  }
}

interface AcquireParams {
  readonly fs: FsLike;
  readonly p: string;
  readonly isAlive: (pid: number) => boolean;
  readonly now: () => number;
  readonly maxRetries: number | undefined;
  readonly retryDelayMs: number;
  readonly deadlineMs: number;
}

function pollDelay(baseMs: number): number {
  if (baseMs <= 0) return 0;
  const hi = MATH_MIN(baseMs, 5);
  return 1 + MATH_RANDOM() * (hi - 1 > 0 ? hi - 1 : 0);
}

/**
 * Acquire the lock. Returns a handle, or null when the deadline passed (the
 * caller then reports REPLAY_TRACKER_UNAVAILABLE). Throws only for the legacy
 * attempt cap (when supplied) or a non-contention filesystem error.
 */
function acquireLock(a: AcquireParams): LockHandle | null {
  const { fs, p } = a;
  try {
    fs.mkdirSync(dirname(p), { recursive: true });
  } catch {
    /* tolerated; lock create below will surface a real failure */
  }
  const token = randomToken();
  const deadline = DATE_NOW() + a.deadlineMs;
  const useQueue = fs.readdirSync !== undefined;
  if (useQueue) sweepDeadTemps(fs, p, a.isAlive);
  const linkUsable = { ok: true };
  let ticket: string | null = null;
  let attempts = 0;
  let linkEperm = 0;
  try {
    for (;;) {
      if (useQueue) {
        if (ticket === null) ticket = takeTicket(fs, p);
        if (ticket !== null) {
          const st = isMyTurn(fs, p, ticket, a.isAlive);
          if (st === "lost") {
            ticket = null; // our ticket vanished: take a new one
            if (DATE_NOW() >= deadline) return null;
            continue;
          }
          if (st === "wait") {
            if (DATE_NOW() >= deadline) return null;
            sleepSync(pollDelay(a.retryDelayMs));
            continue;
          }
        }
      }
      try {
        createLock(fs, p, lockContent(a.now, token), linkUsable);
        return { token };
      } catch (err) {
        const code = errCode(err);
        if (!isContention(code)) {
          throw new FileBackedReplayTrackerError(
            `failed to acquire lock at ${lockPath(p)}: ${(err as Error).message}`,
          );
        }
        attempts++;
        if (a.maxRetries !== undefined && attempts >= a.maxRetries) {
          throw new FileBackedReplayTrackerError(
            `unable to acquire lock at ${lockPath(p)} after ${String(a.maxRetries)} attempts (last code ${code ?? "none"})`,
          );
        }
        // Positive death only: read the lock, never judge by age, never reclaim an unreadable one.
        let seen: string | null = null;
        try {
          seen = fs.readFileSync(lockPath(p), "utf8");
        } catch {
          seen = null; // vanished between create and read: just retry
        }
        if (seen === null && code === "EPERM" && fs.linkSync !== undefined && !fs.existsSync(lockPath(p))) {
          // EPERM with no lock present repeatedly means the filesystem refuses hard links: use legacy create.
          linkEperm++;
          if (linkEperm >= 20) linkUsable.ok = false;
        }
        if (seen !== null) {
          linkEperm = 0;
          const info = parseLock(seen);
          if (info !== null && holderIsDead(info, a.isAlive)) {
            reclaimDeadLock(fs, p, seen);
            continue;
          }
        }
        if (DATE_NOW() >= deadline) return null;
        sleepSync(pollDelay(a.retryDelayMs));
      }
    }
  } finally {
    if (ticket !== null) removeTicket(fs, p, ticket);
  }
}

/** Release only a lock that still carries our token (never delete another holder's lock). */
function releaseLock(fs: FsLike, p: string, token: string): void {
  let owned = true;
  try {
    const info = parseLock(fs.readFileSync(lockPath(p), "utf8"));
    owned = info !== null && info.token === token;
  } catch {
    owned = true; // unreadable or missing: fall through to the legacy unlink attempt
  }
  if (!owned) return;
  try {
    fs.unlinkSync(lockPath(p));
  } catch {
    /* tolerated; the lock file may already be gone */
  }
}

/** Fencing: abort the publish if the lock no longer carries our token. */
function assertLockHeld(fs: FsLike, p: string, token: string): void {
  let contents: string;
  try {
    contents = fs.readFileSync(lockPath(p), "utf8");
  } catch {
    throw new FileBackedReplayTrackerError(
      `lock at ${lockPath(p)} lost before publish (missing); not accepting`,
    );
  }
  const info = parseLock(contents);
  if (info === null || info.token !== token) {
    throw new FileBackedReplayTrackerError(
      `lock at ${lockPath(p)} lost before publish (owned by another holder); not accepting`,
    );
  }
}

// ---------------------------------------------------------------------------
// Public constructor
// ---------------------------------------------------------------------------

/**
 * Construct a durable, file-backed replay tracker.
 *
 *   - `path` identifies the state file. Sibling files `${path}.tmp`
 *     (atomic-rename staging) and `${path}.lock` (cross-process
 *     serialization) are managed by the tracker; callers must not
 *     create or modify them.
 *   - The state file is written via atomic temp-then-rename with
 *     fsync on the temp file. Directory fsync is best-effort and is
 *     skipped silently on platforms (notably Windows) that do not
 *     expose it.
 *   - Cross-process serialization uses an `openSync(..., "wx")`
 *     lock file containing the holder's PID and a millisecond
 *     timestamp. Stale locks are reclaimed when the holding PID is
 *     no longer alive or when the lock's timestamp exceeds the
 *     stale-lock age threshold.
 *
 * The returned tracker conforms to the synchronous `ReplayTracker`
 * interface and preserves the rejection semantics of
 * `createInMemoryReplayTracker`:
 *
 *   - `NONCE_REPLAYED` when the same nonce is seen again in scope;
 *   - `COUNTER_ROLLBACK` when the counter is not greater than the highest
 *     accepted counter in scope (an equal counter is refused; R30 NINTH).
 *
 * Unrecoverable filesystem-side failures (malformed JSON, empty or
 * truncated state, unsupported version, lock exhaustion) raise
 * `FileBackedReplayTrackerError` rather than silently restarting
 * with an empty tracker.
 *
 * @param path filesystem path identifying the tracker's state file.
 * @param options optional lock and recovery tuning parameters.
 */
export function createFileBackedReplayTracker(
  path: string,
  options?: FileBackedReplayTrackerOptions,
): ReplayTracker {
  // GREEN-12 Item 2: every option is read exactly once, here; the options object is not retained. A tracker built with any
  // injected seam (`_fs`, `_now`, `_isAlive`) runs caller-supplied code at call time, so it is NOT approved: it is returned as a
  // plain structural tracker (diagnostic use, direct verifyAttestation use), and the gate's authoritative entry refuses it.
  const fsOpt = options?._fs;
  const nowOpt = options?._now;
  const aliveOpt = options?._isAlive;
  const fs = fsOpt ?? DEFAULT_FS;
  const now = nowOpt ?? DATE_NOW;
  const isAlive = aliveOpt ?? defaultIsAlive;
  const maxLockRetries = options?.maxLockRetries;
  const lockRetryDelayMs = options?.lockRetryDelayMs ?? DEFAULT_LOCK_RETRY_DELAY_MS;
  const lockDeadlineMs = options?.lockDeadlineMs ?? DEFAULT_LOCK_DEADLINE_MS;
  const injected = fsOpt !== undefined || nowOpt !== undefined || aliveOpt !== undefined;

  const recordReplayAttempt: RecordReplayAttempt = (scope, nonce, counter) => {
      const handle = acquireLock({
        fs,
        p: path,
        isAlive,
        now,
        maxRetries: maxLockRetries,
        retryDelayMs: lockRetryDelayMs,
        deadlineMs: lockDeadlineMs,
      });
      if (handle === null) {
        // Could not obtain our turn before the deadline: fail closed, never accept.
        return { accepted: false, reason: "REPLAY_TRACKER_UNAVAILABLE" as ReplayRejectionCode };
      }
      try {
        const { state, migrated } = loadState(fs, path);
        if (migrated) {
          // CONTINUOUS-1 Phase 4: publish the migrated state FIRST, atomically (temp file, fsync, fencing, rename), before any
          // decision. If that cannot complete, fail closed: the error propagates exactly as any failed publish does (the caller
          // observes a thrown error, never an accept), the old file is left exactly as it was (never edited in place, never
          // truncated, never reset), and the next attempt migrates again from the intact old state.
          saveState(fs, path, state, () => {
            assertLockHeld(fs, path, handle.token);
          });
        }
        const unmigratable = state.unmigratable ?? [];
        // a scope whose LEGACY key names an unmigratable record fails closed until the deployer resolves that record
        const legacyKey = serializeReplayScope(scope);
        for (const u of unmigratable) {
          if (u.key === legacyKey) return { accepted: false, reason: "REPLAY_TRACKER_UNAVAILABLE" as ReplayRejectionCode };
        }
        const scopes = stateToMap(state);
        const key = encodeReplayScope(scope);
        let scopeState = scopes.get(key);
        if (scopeState === undefined) {
          scopeState = { seenNonces: new SET_CTOR<string>(), maxCounter: null };
          scopes.set(key, scopeState);
        }
        const nonceHex = bytesToHex(nonce);

        // Replay rejection semantics match the in-memory tracker.
        if (scopeState.seenNonces.has(nonceHex)) {
          return { accepted: false, reason: "NONCE_REPLAYED" as ReplayRejectionCode };
        }
        // R30 NINTH: equal counter refused, exactly as the in-memory tracker (a scope with no accepted counter accepts any counter, 0 included).
    if (scopeState.maxCounter !== null && counter <= scopeState.maxCounter) {
          return {
            accepted: false,
            reason: "COUNTER_ROLLBACK" as ReplayRejectionCode,
          };
        }

        // Accept and persist atomically before returning. If persistence
        // fails, the lock is released by the finally below and the
        // error propagates; the caller observes a thrown error rather
        // than a silently lost accept.
        scopeState.seenNonces.add(nonceHex);
        if (scopeState.maxCounter === null || counter > scopeState.maxCounter) {
          scopeState.maxCounter = counter;
        }
        saveState(fs, path, mapToState(scopes, unmigratable), () => {
          assertLockHeld(fs, path, handle.token);
        });
        return { accepted: true };
      } finally {
        releaseLock(fs, path, handle.token);
      }
  };
  if (injected) return { recordReplayAttempt };
  const tracker = sealReplayTracker(FILE_BACKED_PROTO, recordReplayAttempt);
  weakMapSet(APPROVED_FILE_BACKED, tracker, recordReplayAttempt);
  return tracker;
}

// `_INTERNALS` (test introspection) now lives in
// "./replay-tracker-file-internals.ts" so it is not a runtime export of the
// supported "@blackbox/core/replay-tracker-file" entrypoint.
