// SPDX-License-Identifier: Apache-2.0
// A2 VERSIONED (Chair ruling A2, Owner approval, 29 Nov): identical to the superseded original (items/launch/w1reg/superseded/) except the
// revokedKeyIds-at-verifyAttestation rows marked A2, which now require a fail-closed RETURN (never a throw, no caller has()). See A2-SUPERSESSION-REGISTRATION.md.
// Copyright Black Box Protocol.
// W1-REG-01 options evidence (items/launch/w1reg/OPTIONS-REGISTRATION.md, registered before this file). Observes; changes nothing.
// Rows marked "after the multi-path change" are expected to fail on staging (live reads) and pass under option A or B.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createInMemoryReplayTracker, ed25519PublicKey, issueAttestation, issueMultiSignerAttestation, serializeKeyId, verifyAttestation, verifyMultiSignerReceipt } from "../src/index.ts";
import type { KeyId, TrustAnchorBundle } from "../src/index.ts";

const key = (seed: number, issuerId: string) => { const secretKey = new Uint8Array(32).map((_, i) => (seed * 13 + i + 5) & 0xff); return { secretKey, publicKey: ed25519PublicKey(secretKey), keyId: { issuerId, keyVersion: 0 } as KeyId }; };
const k = key(3, "w1r-iss"), co = key(4, "w1r-co");
let n = 0;
const nonce = () => new Uint8Array(16).map((_, i) => (n * 7 + i) & 0xff);
const single = () => { n++; return issueAttestation({ issuerId: k.keyId.issuerId, keyVersion: 0, secretKey: k.secretKey, publicKey: k.publicKey, nonce: nonce(), counter: BigInt(n), timestamp: "2026-06-01T00:00:00Z", bundleVersion: 0, payload: new Uint8Array([1]), streamId: "w1r" }); };
const multi = () => { n++; return issueMultiSignerAttestation({ issuerId: k.keyId.issuerId, keyVersion: 0, secretKey: k.secretKey, publicKey: k.publicKey, nonce: nonce(), counter: BigInt(n), timestamp: "2026-06-01T00:00:00Z", bundleVersion: 0, payload: new Uint8Array([1]), streamId: "w1r", cosigners: [{ issuerId: co.keyId.issuerId, keyVersion: 0, secretKey: co.secretKey, publicKey: co.publicKey }] }); };
const keys = () => new Map([[serializeKeyId(k.keyId), k.publicKey], [serializeKeyId(co.keyId), co.publicKey]]);
const base = (revokedKeyIds: unknown) => ({ bundleVersion: 0, authorizedIssuers: [k.keyId, co.keyId], publicKeysByKeyId: keys(), revokedKeyIds }) as unknown as TrustAnchorBundle;
const CO = serializeKeyId(co.keyId), K = serializeKeyId(k.keyId);
/** A replay tracker whose callback mutates `target` during verification. */
const mutatingCtx = (mutate: () => void) => { const inner = createInMemoryReplayTracker(); return { replayMode: "strict" as const, replayTracker: { recordReplayAttempt: (...a: Parameters<typeof inner.recordReplayAttempt>) => { mutate(); return inner.recordReplayAttempt(...a); } } }; };
const ctx = () => ({ replayTracker: createInMemoryReplayTracker(), replayMode: "strict" as const });
const run = (f: () => unknown): { threw?: string; composite?: unknown; codes?: string[] } => {
  try { const r = f() as { composite: unknown; perAxisErrors?: { code: string }[]; receiptPerAxisErrors?: { code: string }[] }; return { composite: r.composite, codes: (r.perAxisErrors ?? r.receiptPerAxisErrors ?? []).map((e) => e.code) }; }
  catch (e) { return { threw: (e as Error).name }; }
};

test("W1R-3a (control, ordering) multi: the replay callback ADDS the cosigner to the caller's Set during verification: still composite true", () => {
  const s = new Set<string>();
  const r = run(() => verifyMultiSignerReceipt(multi(), base(s), mutatingCtx(() => { s.add(CO); }) as never));
  assert.equal(r.composite, true, JSON.stringify(r));
});
test("W1R-3b (control, ordering) multi: the replay callback REMOVES the revoked cosigner: still composite false, KEY_REVOKED", () => {
  const s = new Set<string>([CO]);
  const r = run(() => verifyMultiSignerReceipt(multi(), base(s), mutatingCtx(() => { s.delete(CO); }) as never));
  assert.equal(r.composite, false); assert.ok(r.codes?.includes("KEY_REVOKED"), JSON.stringify(r));
});
test("W1R-3c (control) single: the same two mutations do not change the outcome", () => {
  const s1 = new Set<string>();
  assert.equal(run(() => verifyAttestation(single(), k.keyId, base(s1), mutatingCtx(() => { s1.add(K); }) as never)).composite, true);
  const s2 = new Set<string>([K]);
  const r = run(() => verifyAttestation(single(), k.keyId, base(s2), mutatingCtx(() => { s2.delete(K); }) as never));
  assert.equal(r.composite, false); assert.ok(r.codes?.includes("KEY_REVOKED"));
});
test("W1R-3d (after the multi-path change) multi: a revokedKeyIds ACCESSOR that revokes on the first read and is empty afterwards cannot pass; it runs at most once", () => {
  let reads = 0;
  const b = { bundleVersion: 0, authorizedIssuers: [k.keyId, co.keyId], publicKeysByKeyId: keys(), get revokedKeyIds() { reads++; return reads === 1 ? new Set([CO]) : new Set<string>(); } } as unknown as TrustAnchorBundle;
  const r = run(() => verifyMultiSignerReceipt(multi(), b, ctx()));
  assert.notEqual(r.composite, true, `live re-reads let a revoked signer pass: ${JSON.stringify(r)} reads=${reads}`);
  assert.ok(reads <= 1, `revokedKeyIds read ${reads} times`);
});
test("W1R-3e (control) single: the same accessor runs at most once and the outcome fails closed", () => {
  let reads = 0;
  const b = { bundleVersion: 0, authorizedIssuers: [k.keyId], publicKeysByKeyId: keys(), get revokedKeyIds() { reads++; return reads === 1 ? new Set([K]) : new Set<string>(); } } as unknown as TrustAnchorBundle;
  const r = run(() => verifyAttestation(single(), k.keyId, b, ctx()));
  assert.notEqual(r.composite, true, JSON.stringify(r));
  assert.ok(reads <= 1, `read ${reads} times`);
});
test("W1R-5a-A2 single: Proxy({}) and a getter-bearing object as revokedKeyIds RETURN composite false (A2: never throw); the getter never runs", () => {
  let getterRuns = 0;
  { const r = run(() => verifyAttestation(single(), k.keyId, base(new Proxy({}, {})), ctx())); assert.equal(r.threw, undefined, "W1R-5a-A2 Proxy({}): must return"); assert.equal(r.composite, false); }
  { const r = run(() => verifyAttestation(single(), k.keyId, base({ get x() { getterRuns++; return true; } }), ctx())); assert.equal(r.threw, undefined, "W1R-5a-A2 getter object: must return"); assert.equal(r.composite, false); }
  assert.equal(getterRuns, 0);
});
test("W1R-5b (after the multi-path change) multi: Proxy and getter-bearing objects return composite false with REVOCATION_EVIDENCE_INVALID; no getter and no has trap runs", () => {
  let calls = 0;
  const px = new Proxy({}, { get: (_t, p) => { calls++; return p === "has" ? () => false : undefined; } });
  const r1 = run(() => verifyMultiSignerReceipt(multi(), base(px), ctx()));
  const r2 = run(() => verifyMultiSignerReceipt(multi(), base({ get has() { calls++; return () => false; } }), ctx()));
  for (const r of [r1, r2]) { assert.equal(r.threw, undefined); assert.equal(r.composite, false, JSON.stringify(r)); assert.ok(r.codes?.includes("REVOCATION_EVIDENCE_INVALID"), JSON.stringify(r)); }
  assert.equal(calls, 0, "caller code ran inside verification");
});
