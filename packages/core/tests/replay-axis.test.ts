// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  createInMemoryReplayTracker,
  ed25519PublicKey,
  serializeKeyId,
  verifyAttestation,
} from "../src/index.ts";
import type { KeyId, ReplayTracker, TrustAnchorBundle, VerificationContext } from "../src/index.ts";
// S8-28 step 5: the internal legacy entry (stream ID optional); listed in packages/core/LEGACY-ISSUANCE-CALLERS.md
import { issueAttestation } from "../src/index.ts";
// LEGACY BYTES on purpose: inputs with no stream ID (the deliberate legacy-receipt cases) come from the internal legacy entry;
// every input with a stream ID goes through public issuance.
import { issueAttestation as issueLegacyAttestation } from "../src/legacy-issuance.ts";
import type { IssuanceInput } from "../src/legacy-issuance.ts";

function makeSecret(seed: number): Uint8Array {
  const k = new Uint8Array(32);
  for (let i = 0; i < 32; i++) k[i] = (seed + i + 1) & 0xff;
  return k;
}

function makeNonce(seed: number): Uint8Array {
  const n = new Uint8Array(16);
  for (let i = 0; i < 16; i++) n[i] = (seed * 13 + i) & 0xff;
  return n;
}

function makeKeyMaterial(seed = 1) {
  const secretKey = makeSecret(seed);
  const publicKey = ed25519PublicKey(secretKey);
  const keyId: KeyId = { issuerId: `issuer-${seed}`, keyVersion: 0 };
  const bundle: TrustAnchorBundle = {
    bundleVersion: 0,
    authorizedIssuers: [keyId],
    publicKeysByKeyId: new Map([[serializeKeyId(keyId), publicKey]]),
    revokedKeyIds: new Set<string>(),
  };
  return { secretKey, publicKey, keyId, bundle };
}

function issue(opts: {
  secretKey: Uint8Array;
  publicKey: Uint8Array;
  keyId: KeyId;
  nonce?: Uint8Array;
  counter?: bigint;
  streamId?: string;
  receiptKind?: string;
  timestamp?: string;
}): Uint8Array {
  const input: IssuanceInput = {
    issuerId: opts.keyId.issuerId,
    keyVersion: opts.keyId.keyVersion,
    secretKey: opts.secretKey,
    publicKey: opts.publicKey,
    nonce: opts.nonce ?? makeNonce(1),
    counter: opts.counter ?? 0n,
    timestamp: opts.timestamp ?? "2026-06-01T00:00:00Z",
    bundleVersion: 0,
    payload: new Uint8Array([1, 2, 3, 4]),
    streamId: opts.streamId,
    receiptKind: opts.receiptKind,
  };
  return input.streamId === undefined ? issueLegacyAttestation(input) : issueAttestation({ ...input, streamId: input.streamId });
}

test("replay axis: legacy receipt (no streamId), legacy mode → not_evaluated LEGACY_STREAM_ID_MISSING", () => {
  const km = makeKeyMaterial();
  const env = issue({ ...km });
  const ctx: VerificationContext = { replayMode: "legacy" };
  const r = verifyAttestation(env, km.keyId, km.bundle, ctx);
  assert.equal(r.axes.cryptographic, true);
  assert.equal(r.axes.semantic, true);
  assert.equal(r.axes.replay, "not_evaluated");
  assert.equal(r.composite, true, "legacy receipt in legacy mode must not flip composite");
  const err = r.perAxisErrors.find((e) => e.axis === "replay");
  assert.ok(err);
  assert.equal(err.code, "LEGACY_STREAM_ID_MISSING");
});

test("replay axis: legacy receipt, strict mode → replay axis FAILS with LEGACY_STREAM_ID_MISSING", () => {
  const km = makeKeyMaterial();
  const env = issue({ ...km });
  const ctx: VerificationContext = { replayMode: "strict" };
  const r = verifyAttestation(env, km.keyId, km.bundle, ctx);
  assert.equal(r.axes.replay, false);
  assert.equal(r.composite, false);
  const err = r.perAxisErrors.find((e) => e.axis === "replay");
  assert.ok(err && err.code === "LEGACY_STREAM_ID_MISSING");
});

test("replay axis: legacy receipt, inspect mode → not_evaluated, composite unaffected", () => {
  const km = makeKeyMaterial();
  const env = issue({ ...km });
  const r = verifyAttestation(env, km.keyId, km.bundle, { replayMode: "inspect" });
  assert.equal(r.axes.replay, "not_evaluated");
  assert.equal(r.composite, true);
});

test("replay axis: new receipt, strict mode, tracker missing → REPLAY_TRACKER_UNAVAILABLE fail", () => {
  const km = makeKeyMaterial();
  const env = issue({ ...km, streamId: "s1" });
  const r = verifyAttestation(env, km.keyId, km.bundle, { replayMode: "strict" });
  assert.equal(r.axes.replay, false);
  assert.equal(r.composite, false);
  const err = r.perAxisErrors.find((e) => e.axis === "replay");
  assert.ok(err && err.code === "REPLAY_TRACKER_UNAVAILABLE");
});

test("replay axis: new receipt, inspect mode, tracker missing → not_evaluated, composite unaffected", () => {
  const km = makeKeyMaterial();
  const env = issue({ ...km, streamId: "s1" });
  const r = verifyAttestation(env, km.keyId, km.bundle, { replayMode: "inspect" });
  assert.equal(r.axes.replay, "not_evaluated");
  assert.equal(r.composite, true);
  const err = r.perAxisErrors.find((e) => e.axis === "replay");
  assert.ok(err && err.code === "REPLAY_TRACKER_UNAVAILABLE");
});

test("replay axis: new receipt, strict mode, tracker present → ACCEPTED", () => {
  const km = makeKeyMaterial();
  const tracker = createInMemoryReplayTracker();
  const env = issue({ ...km, streamId: "s1", nonce: makeNonce(100), counter: 0n });
  const r = verifyAttestation(env, km.keyId, km.bundle, {
    replayMode: "strict",
    replayTracker: tracker,
  });
  assert.equal(r.axes.replay, true);
  assert.equal(r.composite, true);
});

test("replay axis: nonce replay → NONCE_REPLAYED on second verify", () => {
  const km = makeKeyMaterial();
  const tracker = createInMemoryReplayTracker();
  const env = issue({ ...km, streamId: "s1", nonce: makeNonce(200), counter: 5n });
  // First verify accepts and consumes.
  const r1 = verifyAttestation(env, km.keyId, km.bundle, {
    replayMode: "strict",
    replayTracker: tracker,
  });
  assert.equal(r1.axes.replay, true);
  // Second verify (same envelope, same tracker) → NONCE_REPLAYED.
  const r2 = verifyAttestation(env, km.keyId, km.bundle, {
    replayMode: "strict",
    replayTracker: tracker,
  });
  assert.equal(r2.axes.replay, false);
  assert.equal(r2.composite, false);
  const err = r2.perAxisErrors.find((e) => e.axis === "replay");
  assert.ok(err && err.code === "NONCE_REPLAYED");
});

test("replay axis: counter rollback → COUNTER_ROLLBACK", () => {
  const km = makeKeyMaterial();
  const tracker = createInMemoryReplayTracker();
  // Issue + verify a high-counter receipt first.
  const eHi = issue({ ...km, streamId: "s1", nonce: makeNonce(300), counter: 10n });
  verifyAttestation(eHi, km.keyId, km.bundle, {
    replayMode: "strict",
    replayTracker: tracker,
  });
  // Issue a low-counter receipt with a fresh nonce.
  const eLo = issue({ ...km, streamId: "s1", nonce: makeNonce(301), counter: 5n });
  const r = verifyAttestation(eLo, km.keyId, km.bundle, {
    replayMode: "strict",
    replayTracker: tracker,
  });
  assert.equal(r.axes.replay, false);
  const err = r.perAxisErrors.find((e) => e.axis === "replay");
  assert.ok(err && err.code === "COUNTER_ROLLBACK");
});

test("replay axis: tampered envelope → crypto fails AND tracker is NOT consumed", () => {
  const km = makeKeyMaterial();
  const tracker = createInMemoryReplayTracker();
  const env = issue({ ...km, streamId: "s1", nonce: makeNonce(400), counter: 0n });
  // Tamper the last byte → crypto axis fails.
  const tampered = new Uint8Array(env);
  tampered[tampered.length - 1] = (tampered[tampered.length - 1] as number) ^ 0xff;
  const r = verifyAttestation(tampered, km.keyId, km.bundle, {
    replayMode: "strict",
    replayTracker: tracker,
  });
  assert.equal(r.axes.cryptographic, false);
  assert.equal(r.axes.replay, "not_evaluated", "tampered receipt must NOT call tracker");
  // Now issue a fresh, untampered envelope with the SAME nonce; it must still
  // be accepted by the tracker (proves the tampered attempt did not poison).
  const fresh = issue({ ...km, streamId: "s1", nonce: makeNonce(400), counter: 0n });
  const rFresh = verifyAttestation(fresh, km.keyId, km.bundle, {
    replayMode: "strict",
    replayTracker: tracker,
  });
  assert.equal(rFresh.axes.replay, true, "tracker must still accept the same nonce after a failed crypto attempt");
});

test("replay axis: scope isolation — same nonce across different streamId both accepted", () => {
  const km = makeKeyMaterial();
  const tracker = createInMemoryReplayTracker();
  const n = makeNonce(500);
  const e1 = issue({ ...km, streamId: "s1", nonce: n, counter: 0n });
  const e2 = issue({ ...km, streamId: "s2", nonce: n, counter: 0n });
  const r1 = verifyAttestation(e1, km.keyId, km.bundle, {
    replayMode: "strict",
    replayTracker: tracker,
  });
  const r2 = verifyAttestation(e2, km.keyId, km.bundle, {
    replayMode: "strict",
    replayTracker: tracker,
  });
  assert.equal(r1.axes.replay, true);
  assert.equal(r2.axes.replay, true);
});

test("replay axis: ENVELOPE_PARSE_FAILED forces replay axis false (broadcast pattern)", () => {
  const km = makeKeyMaterial();
  const tracker = createInMemoryReplayTracker();
  const garbage = new Uint8Array([0xff, 0xff, 0xff, 0xff]);
  const r = verifyAttestation(garbage, km.keyId, km.bundle, {
    replayMode: "strict",
    replayTracker: tracker,
  });
  // All six axes report ENVELOPE_PARSE_FAILED; replay is FALSE (not not_evaluated)
  // because the envelope is unparseable — broadcast pattern: every axis emits
  // ENVELOPE_PARSE_FAILED when the envelope itself cannot be decoded.
  assert.equal(r.axes.replay, false);
  const replayErr = r.perAxisErrors.find((e) => e.axis === "replay");
  assert.ok(replayErr && replayErr.code === "ENVELOPE_PARSE_FAILED");
});

test("replay axis: receiptKind extension does not break verification or tracker scope", () => {
  const km = makeKeyMaterial();
  const tracker = createInMemoryReplayTracker();
  const env = issue({
    ...km,
    streamId: "s1",
    receiptKind: "decision",
    nonce: makeNonce(600),
    counter: 0n,
  });
  const r = verifyAttestation(env, km.keyId, km.bundle, {
    replayMode: "strict",
    replayTracker: tracker,
  });
  assert.equal(r.axes.replay, true);
  assert.equal(r.composite, true);
});

// Stub tracker that always reports unavailable — proves the
// REPLAY_TRACKER_UNAVAILABLE code path round-trips end-to-end.
const ALWAYS_UNAVAILABLE_TRACKER: ReplayTracker = {
  recordReplayAttempt() {
    return { accepted: false, reason: "REPLAY_TRACKER_UNAVAILABLE" };
  },
};

test("replay axis: tracker reports REPLAY_TRACKER_UNAVAILABLE → strict mode fails composite", () => {
  const km = makeKeyMaterial();
  const env = issue({ ...km, streamId: "s1", nonce: makeNonce(700), counter: 0n });
  const r = verifyAttestation(env, km.keyId, km.bundle, {
    replayMode: "strict",
    replayTracker: ALWAYS_UNAVAILABLE_TRACKER,
  });
  assert.equal(r.axes.replay, false);
  assert.equal(r.composite, false);
  const err = r.perAxisErrors.find((e) => e.axis === "replay");
  assert.ok(err && err.code === "REPLAY_TRACKER_UNAVAILABLE");
});

test("replay axis: default mode (no replayMode) is legacy", () => {
  const km = makeKeyMaterial();
  const env = issue({ ...km }); // legacy receipt
  const r = verifyAttestation(env, km.keyId, km.bundle, {}); // no replayMode
  assert.equal(r.axes.replay, "not_evaluated");
  assert.equal(r.composite, true);
});
