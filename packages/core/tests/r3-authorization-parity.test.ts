// SPDX-License-Identifier: Apache-2.0
// R3 regression tests for D2 (authorization before replay consumption) and decision "missing revocation evidence cannot
// confirm". Owner decisions, launch note v2 section 1: "authorization failure does not consume replay state"; "stale/missing
// revocation evidence cannot confirm authorization"; "any revoked required signer fails".
// Covers every path in design.md 3.1 that decides authorization before consuming: single-signer verify and multi-signer verify
// (the gate, the CLI and the connectors call verifyAttestation and have their own parity tests in their packages).
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  createInMemoryReplayTracker,
  ed25519PublicKey,
  issueAttestation,
  issueMultiSignerAttestation,
  serializeKeyId,
  verifyAttestation,
  verifyMultiSignerReceipt,
} from "../src/index.ts";
import type { KeyId, ReplayTracker, TrustAnchorBundle, VerificationContext } from "../src/index.ts";

interface Key { secretKey: Uint8Array; publicKey: Uint8Array; keyId: KeyId }
function key(seed: number, issuerId: string): Key {
  const secretKey = new Uint8Array(32).map((_, i) => (seed + i + 1) & 0xff);
  return { secretKey, publicKey: ed25519PublicKey(secretKey), keyId: { issuerId, keyVersion: 0 } };
}
const NONCE = new Uint8Array(16).map((_, i) => (13 + i + 7) & 0xff);
function bundle(keys: Key[], o: { authorized?: Key[]; revoked?: string[] | "missing" } = {}): TrustAnchorBundle {
  const m = new Map<string, Uint8Array>();
  for (const k of keys) m.set(serializeKeyId(k.keyId), k.publicKey);
  const base = { bundleVersion: 0, authorizedIssuers: (o.authorized ?? keys).map((k) => k.keyId), publicKeysByKeyId: m };
  return o.revoked === "missing" ? base : { ...base, revokedKeyIds: new Set<string>(o.revoked ?? []) };
}
function single(k: Key): Uint8Array {
  return issueAttestation({
    issuerId: k.keyId.issuerId, keyVersion: 0, secretKey: k.secretKey, publicKey: k.publicKey, nonce: NONCE, counter: 5n,
    timestamp: "2026-06-01T00:00:00Z", bundleVersion: 0, payload: new Uint8Array([1]), streamId: "s",
  });
}
function multi(body: Key, co: Key[]): Uint8Array {
  return issueMultiSignerAttestation({
    issuerId: body.keyId.issuerId, keyVersion: 0, secretKey: body.secretKey, publicKey: body.publicKey, nonce: NONCE, counter: 5n,
    timestamp: "2026-06-01T00:00:00Z", bundleVersion: 0, payload: new Uint8Array([1]), streamId: "s",
    cosigners: co.map((c) => ({ issuerId: c.keyId.issuerId, keyVersion: 0, secretKey: c.secretKey, publicKey: c.publicKey })),
  });
}
const scopeOf = (k: Key) => ({ issuerKeyId: k.keyId, streamId: "s" }) as const;
function spyTracker(): { tracker: ReplayTracker; calls: () => number } {
  const inner = createInMemoryReplayTracker(); let n = 0;
  return { tracker: { recordReplayAttempt: (s, nn, c) => { n++; return inner.recordReplayAttempt(s, nn, c); } }, calls: () => n };
}

const k = key(3, "iss");
interface Case { name: string; b: TrustAnchorBundle; extra?: Partial<VerificationContext>; axis: "authorization" | "revocation" | "temporal" }
const cases: Case[] = [
  { name: "authorization false: key in publicKeysByKeyId but issuer NOT in authorizedIssuers", b: bundle([k], { authorized: [] }), axis: "authorization" },
  { name: "revocation false: signer revoked", b: bundle([k], { revoked: [serializeKeyId(k.keyId)] }), axis: "revocation" },
  { name: "revocation false: revocation set MISSING (cannot confirm)", b: bundle([k], { revoked: "missing" }), axis: "revocation" },
  { name: "temporal false: counter regression against lastSeen", b: bundle([k]), extra: { lastSeenCounterByKeyId: new Map([[serializeKeyId(k.keyId), 9n]]) }, axis: "temporal" },
];

// ---- single-signer verify (verifier.ts evalReplayAxis) -------------------------------------------------------------------
for (const c of cases) {
  test(`D2 single-signer parity: ${c.name} => replay not_evaluated, tracker NOT called, nonce still free`, () => {
    const { tracker, calls } = spyTracker();
    const res = verifyAttestation(single(k), k.keyId, c.b, { replayTracker: tracker, replayMode: "strict", ...c.extra });
    assert.equal(res.axes[c.axis], false);
    assert.equal(res.axes.replay, "not_evaluated");
    assert.equal(res.composite, false);
    assert.equal(calls(), 0, "tracker must not be called");
    assert.equal(tracker.recordReplayAttempt(scopeOf(k), NONCE, 5n).accepted, true, "nonce must still be free");
  });
}
test("D2 single-signer: missing revocation evidence reports REVOCATION_EVIDENCE_MISSING (not KEY_REVOKED)", () => {
  const res = verifyAttestation(single(k), k.keyId, bundle([k], { revoked: "missing" }));
  assert.ok(res.perAxisErrors.some((e) => e.code === "REVOCATION_EVIDENCE_MISSING"));
  assert.ok(!res.perAxisErrors.some((e) => e.code === "KEY_REVOKED"));
});
test("D2 single-signer: an explicit EMPTY revocation set is valid evidence (nothing revoked): composite true", () => {
  assert.equal(verifyAttestation(single(k), k.keyId, bundle([k], { revoked: [] })).composite, true);
});
test("D2 single-signer: fully valid receipt consumes (replay true), the second use is NONCE_REPLAYED", () => {
  const tracker = createInMemoryReplayTracker(); const ctx: VerificationContext = { replayTracker: tracker, replayMode: "strict" };
  assert.equal(verifyAttestation(single(k), k.keyId, bundle([k]), ctx).axes.replay, true);
  const again = verifyAttestation(single(k), k.keyId, bundle([k]), ctx);
  assert.equal(again.axes.replay, false); assert.equal(again.composite, false);
});
test("D2 single-signer: opt-out replayConsumption=after-signature-and-schema still consumes for an unauthorized issuer (explicit earlier behaviour)", () => {
  const { tracker, calls } = spyTracker();
  const res = verifyAttestation(single(k), k.keyId, bundle([k], { authorized: [] }), { replayTracker: tracker, replayMode: "strict", replayConsumption: "after-signature-and-schema" });
  assert.equal(res.axes.authorization, false); assert.equal(res.axes.replay, true); assert.equal(calls(), 1);
});
test("D2 single-signer: removal from the authorized list denies even though the key stays in the bundle", () => {
  const other = key(4, "other");
  assert.equal(verifyAttestation(single(k), k.keyId, bundle([k, other], { authorized: [other] })).axes.authorization, false);
  assert.equal(verifyAttestation(single(k), k.keyId, bundle([k, other], { authorized: [k] })).axes.authorization, true);
});

// ---- multi-signer verify (multi-signer-verifier.ts evalReceiptReplay) ----------------------------------------------------
const body = key(10, "body"), co = key(11, "co-a");
const mcases: Case[] = [
  { name: "authorization false: body key in the map but body issuer NOT authorized", b: bundle([body, co], { authorized: [co] }), axis: "authorization" },
  { name: "revocation false: cosigner revoked", b: bundle([body, co], { revoked: [serializeKeyId(co.keyId)] }), axis: "revocation" },
  { name: "revocation false: revocation set MISSING", b: bundle([body, co], { revoked: "missing" }), axis: "revocation" },
  { name: "temporal false: counter regression", b: bundle([body, co]), extra: { lastSeenCounterByKeyId: new Map([[serializeKeyId(body.keyId), 9n]]) }, axis: "temporal" },
];
for (const c of mcases) {
  test(`D2 multi-signer parity: ${c.name} => replay not_evaluated, tracker NOT called, nonce still free`, () => {
    const { tracker, calls } = spyTracker();
    const r = verifyMultiSignerReceipt(multi(body, [co]), c.b, { replayTracker: tracker, replayMode: "strict", ...c.extra });
    assert.equal(r[c.axis], false);
    assert.equal(r.replay, "not_evaluated");
    assert.equal(r.composite, false);
    assert.equal(calls(), 0);
    assert.equal(tracker.recordReplayAttempt(scopeOf(body), NONCE, 5n).accepted, true, "nonce must still be free");
  });
}
test("D2 multi-signer: valid receipt consumes; explicit empty revocation set is valid evidence", () => {
  const tracker = createInMemoryReplayTracker(); const ctx: VerificationContext = { replayTracker: tracker, replayMode: "strict" };
  const r = verifyMultiSignerReceipt(multi(body, [co]), bundle([body, co], { revoked: [] }), ctx);
  assert.equal(r.replay, true); assert.equal(r.composite, true);
  assert.equal(verifyMultiSignerReceipt(multi(body, [co]), bundle([body, co], { revoked: [] }), ctx).replay, false);
});
test("D2 multi-signer: opt-out after-signature-and-schema still consumes for an unauthorized body issuer", () => {
  const { tracker, calls } = spyTracker();
  const r = verifyMultiSignerReceipt(multi(body, [co]), bundle([body, co], { authorized: [co] }), { replayTracker: tracker, replayMode: "strict", replayConsumption: "after-signature-and-schema" });
  assert.equal(r.authorization, false); assert.equal(r.replay, true); assert.equal(calls(), 1);
});

// ---- L2: a throwing tracker is a clean replay failure everywhere ---------------------------------------------------------
const THROWING: ReplayTracker = { recordReplayAttempt() { throw new Error("tracker exploded: EIO"); } };
test("L2 single-signer: tracker throws => no exception, replay false, REPLAY_TRACKER_UNAVAILABLE, composite false", () => {
  const res = verifyAttestation(single(k), k.keyId, bundle([k]), { replayTracker: THROWING, replayMode: "strict" });
  assert.equal(res.axes.replay, false); assert.equal(res.composite, false);
  assert.ok(res.perAxisErrors.some((e) => e.code === "REPLAY_TRACKER_UNAVAILABLE" && /tracker exploded/.test(e.message)));
});
test("L2 multi-signer: tracker throws => no exception, replay false, REPLAY_TRACKER_UNAVAILABLE, composite false", () => {
  const r = verifyMultiSignerReceipt(multi(body, [co]), bundle([body, co]), { replayTracker: THROWING, replayMode: "strict" });
  assert.equal(r.replay, false); assert.equal(r.composite, false);
  assert.ok(r.receiptPerAxisErrors.some((e) => e.code === "REPLAY_TRACKER_UNAVAILABLE"));
});
