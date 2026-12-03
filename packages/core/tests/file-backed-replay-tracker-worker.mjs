// SPDX-License-Identifier: Apache-2.0
//
// Multi-process worker for the file-backed replay tracker tests.
//
// This script is intentionally a `.mjs` file with NO TypeScript imports.
// It implements the lock-acquire / read-decide / atomic-write / lock-release
// protocol directly using `node:fs`, matching the tracker's wire format so
// the test can verify cross-process serialization without needing a tsx
// loader for the child process.
//
// CLI:
//   node file-backed-replay-tracker-worker.mjs <command> <trackerPath> <args...>
//
// Commands:
//   claim <scopeKey> <nonceHex> <counter>
//     Attempt to claim a single (nonce, counter) pair in <scopeKey>.
//     Prints a single JSON line to stdout: {"accepted":true} or
//     {"accepted":false,"reason":"NONCE_REPLAYED"|"COUNTER_ROLLBACK"}.
//
//   claim-range <scopeKey> <nonceStart> <nonceCount> <counter>
//     Attempt to claim a contiguous range of 16-byte nonces, all with the
//     same counter. Prints a single JSON line with an array of results.

import {
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { dirname } from "node:path";

const STATE_FILE_VERSION = 1;
const DEFAULT_MAX_LOCK_RETRIES = 500;
const DEFAULT_LOCK_RETRY_DELAY_MS = 5;
const DEFAULT_STALE_LOCK_THRESHOLD_MS = 30_000;

function tmpPath(p) {
  return `${p}.tmp`;
}

function lockPath(p) {
  return `${p}.lock`;
}

function sleepSync(ms) {
  const start = Date.now();
  while (Date.now() - start < ms) {
    /* busy wait */
  }
}

function isAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

function fsyncDirIfPossible(dir) {
  try {
    const fd = openSync(dir, "r");
    try {
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
  } catch {
    /* best-effort */
  }
}

function acquireLock(p) {
  const dir = dirname(p);
  try {
    mkdirSync(dir, { recursive: true });
  } catch {
    /* tolerated */
  }
  for (let attempt = 0; attempt < DEFAULT_MAX_LOCK_RETRIES; attempt++) {
    try {
      const fd = openSync(lockPath(p), "wx");
      try {
        writeSync(fd, `${String(process.pid)}\n${String(Date.now())}\n`);
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
      return;
    } catch (err) {
      if (err.code !== "EEXIST") {
        throw new Error(`failed to acquire lock: ${err.message}`);
      }
      let stale = false;
      try {
        const contents = readFileSync(lockPath(p), "utf8");
        const parts = contents.split("\n");
        const pid = Number(parts[0]);
        const ts = Number(parts[1]);
        const age = Date.now() - ts;
        if (!isAlive(pid)) stale = true;
        else if (Number.isFinite(age) && age > DEFAULT_STALE_LOCK_THRESHOLD_MS) stale = true;
      } catch {
        /* lock disappeared mid-read */
      }
      if (stale) {
        try {
          unlinkSync(lockPath(p));
        } catch {
          /* racy */
        }
        continue;
      }
      sleepSync(DEFAULT_LOCK_RETRY_DELAY_MS);
    }
  }
  throw new Error(`unable to acquire lock at ${lockPath(p)} after retries`);
}

function releaseLock(p) {
  try {
    unlinkSync(lockPath(p));
  } catch {
    /* tolerated */
  }
}

function loadState(p) {
  if (!existsSync(p)) {
    return { version: STATE_FILE_VERSION, scopes: [] };
  }
  const text = readFileSync(p, "utf8");
  if (text.length === 0) {
    throw new Error("empty state");
  }
  const parsed = JSON.parse(text);
  if (parsed.version !== STATE_FILE_VERSION) {
    throw new Error(`unsupported version ${String(parsed.version)}`);
  }
  return parsed;
}

function saveState(p, state) {
  const dir = dirname(p);
  try {
    mkdirSync(dir, { recursive: true });
  } catch {
    /* tolerated */
  }
  if (existsSync(tmpPath(p))) {
    try {
      unlinkSync(tmpPath(p));
    } catch {
      /* tolerated */
    }
  }
  const text = JSON.stringify(state);
  const fd = openSync(tmpPath(p), "wx");
  try {
    writeSync(fd, text);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  renameSync(tmpPath(p), p);
  fsyncDirIfPossible(dir);
}

function stateToMap(state) {
  const m = new Map();
  for (const s of state.scopes) {
    m.set(s.key, {
      seenNonces: new Set(s.nonces),
      maxCounter: s.maxCounter === null ? null : BigInt(s.maxCounter),
    });
  }
  return m;
}

function mapToState(m) {
  const keys = [...m.keys()].sort();
  const scopes = [];
  for (const key of keys) {
    const v = m.get(key);
    scopes.push({
      key,
      nonces: [...v.seenNonces].sort(),
      maxCounter: v.maxCounter === null ? null : v.maxCounter.toString(),
    });
  }
  return { version: STATE_FILE_VERSION, scopes };
}

function recordReplayAttempt(p, scopeKey, nonceHex, counter) {
  acquireLock(p);
  try {
    const state = loadState(p);
    const scopes = stateToMap(state);
    let scopeState = scopes.get(scopeKey);
    if (scopeState === undefined) {
      scopeState = { seenNonces: new Set(), maxCounter: null };
      scopes.set(scopeKey, scopeState);
    }
    if (scopeState.seenNonces.has(nonceHex)) {
      return { accepted: false, reason: "NONCE_REPLAYED" };
    }
    if (scopeState.maxCounter !== null && counter < scopeState.maxCounter) {
      return { accepted: false, reason: "COUNTER_ROLLBACK" };
    }
    scopeState.seenNonces.add(nonceHex);
    if (scopeState.maxCounter === null || counter > scopeState.maxCounter) {
      scopeState.maxCounter = counter;
    }
    saveState(p, mapToState(scopes));
    return { accepted: true };
  } finally {
    releaseLock(p);
  }
}

const [, , command, trackerPath, ...rest] = process.argv;

try {
  if (command === "claim") {
    const [scopeKey, nonceHex, counterStr] = rest;
    const result = recordReplayAttempt(trackerPath, scopeKey, nonceHex, BigInt(counterStr));
    process.stdout.write(JSON.stringify(result) + "\n");
    process.exit(0);
  } else if (command === "claim-range") {
    const [scopeKey, startStr, countStr, counterStr] = rest;
    const start = Number(startStr);
    const count = Number(countStr);
    const counter = BigInt(counterStr);
    const results = [];
    for (let i = 0; i < count; i++) {
      const v = start + i;
      const nonceHex =
        ((v >>> 24) & 0xff).toString(16).padStart(2, "0") +
        ((v >>> 16) & 0xff).toString(16).padStart(2, "0") +
        ((v >>> 8) & 0xff).toString(16).padStart(2, "0") +
        (v & 0xff).toString(16).padStart(2, "0") +
        "00".repeat(12);
      results.push(recordReplayAttempt(trackerPath, scopeKey, nonceHex, counter));
    }
    process.stdout.write(JSON.stringify(results) + "\n");
    process.exit(0);
  } else {
    process.stderr.write(`unknown command: ${String(command)}\n`);
    process.exit(2);
  }
} catch (err) {
  process.stderr.write(`worker error: ${err.message}\n`);
  process.exit(1);
}
