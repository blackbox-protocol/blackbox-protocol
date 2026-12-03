// SPDX-License-Identifier: Apache-2.0
// Replay tracker — sixth verdict axis substrate.
//
// `recordReplayAttempt` is the SINGLE atomic claim operation. There is no
// separate `check` + `commit` step; an asymmetric split would let issuer and
// external verifier observe inter-step state and produce non-symmetric
// verdicts, breaking verifier symmetry.
//
// The in-memory default tracker is single-process, non-distributed,
// non-durable. Intended for tests, single-process embedded runtimes, and
// as a reference implementation. Production deployments needing
// distributed/durable behavior must supply a custom `ReplayTracker`.

import { serializeKeyId } from "./types.ts";
import type { ReplayScope, ReplayTracker } from "./types.ts";
import { sealReplayTracker, trackerPrototype, weakMapGet, weakMapSet } from "./replay-tracker-seal.ts";
import type { RecordReplayAttempt } from "./replay-tracker-seal.ts";

// GREEN-12 Item 2 (C11-b): the registry of in-memory trackers this library constructed. Module-private: nothing outside this
// module can reach or write it. Key: the instance (identity, not any value the object carries). Value: the implementation captured
// when the instance was built; the gate's authoritative entry runs this captured function and never reads the method off the object.
const APPROVED_IN_MEMORY = new WeakMap<object, RecordReplayAttempt>();
const IN_MEMORY_PROTO = /* @__PURE__ */ trackerPrototype("BlackBoxInMemoryReplayTracker");
// the global constructor the captured implementation uses, read once at module load (a later `globalThis.Set = ...` has no effect)
const SET_CTOR = Set;

/**
 * GREEN-12 Item 2: the implementation this library captured when it constructed `tracker` with `createInMemoryReplayTracker`, or
 * `undefined` for any other object (a copy, a Proxy, an object with the same shape, prototype or name). Read-only: it approves nothing.
 */
export function capturedReplayAttempt(tracker: unknown): RecordReplayAttempt | undefined {
  if (typeof tracker !== "object" || tracker === null) return undefined;
  return weakMapGet(APPROVED_IN_MEMORY, tracker);
}

/**
 * LEGACY scope string, unchanged (public API; also the key format of version-1 file-backed tracker state).
 *
 * Format: `"<issuerId>:<keyVersion>|<streamId>"`. CONTINUOUS-1 Phase 4 (C12-C): this format is AMBIGUOUS when an identifier
 * contains ':' or '|': ("a:1|b", 2, "s") and ("a", 1, "b:2|s") both give "a:1|b:2|s". The library's trackers no longer key their
 * state by it; they use `encodeReplayScope`. It is kept for display and for reading version-1 state during migration.
 */
export function serializeReplayScope(scope: ReplayScope): string {
  return `${serializeKeyId(scope.issuerKeyId)}|${scope.streamId}`;
}

/**
 * CONTINUOUS-1 Phase 4 (C12-C): the UNAMBIGUOUS replay-scope key the library's trackers use. Length-prefixed:
 * `"<len(issuerId)>:<issuerId>|<keyVersion>|<len(streamId)>:<streamId>"`, lengths in UTF-16 code units, decimal. Every identifier
 * is preceded by its exact length, so no character inside it (':', '|', digits, anything) can move a boundary: two distinct
 * (issuerId, keyVersion, streamId) tuples never give the same key. The documented inverse is `decodeReplayScope`.
 */
export function encodeReplayScope(scope: ReplayScope): string {
  const issuerId = scope.issuerKeyId.issuerId;
  const streamId = scope.streamId;
  return `${String(issuerId.length)}:${issuerId}|${String(scope.issuerKeyId.keyVersion)}|${String(streamId.length)}:${streamId}`;
}

/** The inverse of `encodeReplayScope`. Throws on any string that is not exactly one encoded key. */
export function decodeReplayScope(key: string): ReplayScope {
  let i = 0;
  const num = (stop: string): number => {
    const j = key.indexOf(stop, i);
    if (j <= i) throw new Error("decodeReplayScope: malformed key");
    const digits = key.slice(i, j);
    if (!/^(0|[1-9][0-9]*)$/.test(digits)) throw new Error("decodeReplayScope: malformed number");
    i = j + 1;
    return Number(digits);
  };
  const take = (len: number): string => {
    if (i + len > key.length) throw new Error("decodeReplayScope: truncated key");
    const s = key.slice(i, i + len);
    i += len;
    return s;
  };
  const issuerId = take(num(":"));
  if (key[i] !== "|") throw new Error("decodeReplayScope: malformed key");
  i++;
  const keyVersion = num("|");
  const streamId = take(num(":"));
  if (i !== key.length) throw new Error("decodeReplayScope: trailing characters");
  return { issuerKeyId: { issuerId, keyVersion }, streamId };
}

function bytesToHex(bytes: Uint8Array): string {
  const out: Array<string> = [];
  for (let i = 0; i < bytes.length; i++) {
    const byte = bytes[i];
    if (byte === undefined) throw new Error("undefined byte in nonce");
    out.push(byte.toString(16).padStart(2, "0"));
  }
  return out.join("");
}

interface ScopeState {
  seenNonces: Set<string>;
  // null sentinel = no counter yet accepted in this scope.
  maxCounter: bigint | null;
}

/**
 * In-memory default replay tracker.
 *
 * Single-process. Not distributed. Not durable across process restart.
 * Returns `{ accepted: true }` on first valid claim; `NONCE_REPLAYED` if the
 * same nonce was already seen in the same scope; `COUNTER_ROLLBACK` if the
 * counter is not greater than the highest accepted counter in scope (an equal counter is refused).
 *
 * This implementation never returns `REPLAY_TRACKER_UNAVAILABLE` — that code is
 * reserved for callers that supply an external tracker which can be unreachable
 * or for the verifier-level "tracker is undefined" path handled in verifier.ts.
 */
export function createInMemoryReplayTracker(): ReplayTracker {
  const scopes = new Map<string, ScopeState>();

  // GREEN-12 Item 2: the instance is frozen (own, non-writable, non-configurable method; frozen prototype) and its implementation
  // is captured in the module-private registry above.
  const recordReplayAttempt: RecordReplayAttempt = (scope, nonce, counter) => {
      const key = encodeReplayScope(scope); // CONTINUOUS-1 Phase 4: the unambiguous key (process memory only: no migration needed)
      let state = scopes.get(key);
      if (state === undefined) {
        state = { seenNonces: new SET_CTOR<string>(), maxCounter: null };
        scopes.set(key, state);
      }

      const nonceHex = bytesToHex(nonce);

      // Check duplicate nonce FIRST — a replayed receipt should not advance the
      // counter watermark. Ordering matters for the "near-duplicate nonces /
      // counter rollback" combined-attack tests.
      if (state.seenNonces.has(nonceHex)) {
        return { accepted: false, reason: "NONCE_REPLAYED" };
      }

      // R30 NINTH: a counter that is not strictly greater than the highest accepted one in scope is refused (equal included), so two
      // different receipts on one stream cannot share a counter. A scope with no accepted counter yet (null) accepts any counter, 0 included.
      if (state.maxCounter !== null && counter <= state.maxCounter) {
        return { accepted: false, reason: "COUNTER_ROLLBACK" };
      }

      // Atomic claim — both nonce and counter watermark advance together.
      state.seenNonces.add(nonceHex);
      if (state.maxCounter === null || counter > state.maxCounter) {
        state.maxCounter = counter;
      }
      return { accepted: true };
  };
  const tracker = sealReplayTracker(IN_MEMORY_PROTO, recordReplayAttempt);
  weakMapSet(APPROVED_IN_MEMORY, tracker, recordReplayAttempt);
  return tracker;
}
