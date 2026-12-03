// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol
// W1 regression tests, written at the verification entry points (verifyAttestation, verifyMultiSignerReceipt) for the
// repair-branch trust behaviour: missing revocation evidence fails, invalid revocation data fails, a revoked identity
// fails, key-map presence alone never authorizes, and a valid configured trust condition is accepted.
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
import type { KeyId, TrustAnchorBundle } from "../src/index.ts";

interface Key { secretKey: Uint8Array; publicKey: Uint8Array; keyId: KeyId }
function key(seed: number, issuerId: string): Key {
  const secretKey = new Uint8Array(32).map((_, i) => (seed * 7 + i + 3) & 0xff);
  return { secretKey, publicKey: ed25519PublicKey(secretKey), keyId: { issuerId, keyVersion: 0 } };
}
const NONCE = new Uint8Array(16).map((_, i) => (91 + i * 3) & 0xff);
const k = key(1, "w1-iss");
const co = key(2, "w1-co");
const keyMap = (keys: Key[]): Map<string, Uint8Array> => new Map(keys.map((x) => [serializeKeyId(x.keyId), x.publicKey]));

function bundleWith(keys: Key[], over: Record<string, unknown>): TrustAnchorBundle {
  return { bundleVersion: 0, authorizedIssuers: keys.map((x) => x.keyId), publicKeysByKeyId: keyMap(keys), ...over } as unknown as TrustAnchorBundle;
}
function single(): Uint8Array {
  return issueAttestation({ issuerId: k.keyId.issuerId, keyVersion: 0, secretKey: k.secretKey, publicKey: k.publicKey, nonce: NONCE, counter: 1n,
    timestamp: "2026-06-01T00:00:00Z", bundleVersion: 0, payload: new Uint8Array([7]), streamId: "w1" });
}
function multi(): Uint8Array {
  return issueMultiSignerAttestation({ issuerId: k.keyId.issuerId, keyVersion: 0, secretKey: k.secretKey, publicKey: k.publicKey, nonce: NONCE, counter: 1n,
    timestamp: "2026-06-01T00:00:00Z", bundleVersion: 0, payload: new Uint8Array([7]), streamId: "w1",
    cosigners: [{ issuerId: co.keyId.issuerId, keyVersion: 0, secretKey: co.secretKey, publicKey: co.publicKey }] });
}
const ctx = () => ({ replayTracker: createInMemoryReplayTracker(), replayMode: "strict" as const });

// A: valid configured trust condition permits the expected case --------------------------------------------------------
test("W1-TRUST valid configuration (authorized, keyed, explicit empty revocation set): single and multi accepted", () => {
  const s = verifyAttestation(single(), k.keyId, bundleWith([k], { revokedKeyIds: new Set<string>() }), ctx());
  assert.equal(s.composite, true); assert.equal(s.axes.authorization, true); assert.equal(s.axes.revocation, true);
  const m = verifyMultiSignerReceipt(multi(), bundleWith([k, co], { revokedKeyIds: new Set<string>() }), ctx());
  assert.equal(m.composite, true);
});
test("W1-TRUST valid configuration with an unrelated revoked key: still accepted", () => {
  const other = serializeKeyId({ issuerId: "someone-else", keyVersion: 3 });
  assert.equal(verifyAttestation(single(), k.keyId, bundleWith([k], { revokedKeyIds: new Set([other]) }), ctx()).composite, true);
});

// B: missing revocation set fails --------------------------------------------------------------------------------------
test("W1-REVOKE-NEG missing revocation set fails (single, multi) with REVOCATION_EVIDENCE_MISSING", () => {
  const s = verifyAttestation(single(), k.keyId, bundleWith([k], {}), ctx());
  assert.equal(s.composite, false); assert.equal(s.axes.revocation, false);
  assert.ok(s.perAxisErrors.some((e) => e.code === "REVOCATION_EVIDENCE_MISSING"));
  const sUndef = verifyAttestation(single(), k.keyId, bundleWith([k], { revokedKeyIds: undefined }), ctx());
  assert.equal(sUndef.composite, false);
  const m = verifyMultiSignerReceipt(multi(), bundleWith([k, co], {}), ctx());
  assert.equal(m.composite, false); assert.equal(m.revocation, false);
  assert.ok(m.receiptPerAxisErrors.some((e) => e.code === "REVOCATION_EVIDENCE_MISSING"));
});

// C: invalid revocation data fails (never throws, never accepts) -------------------------------------------------------
const throwingHas = { has(): boolean { throw new Error("corrupt revocation store"); } };
const INVALID: Array<[string, unknown]> = [
  ["array", [serializeKeyId(k.keyId)]],
  ["plain object", {}],
  ["null", null],
  ["string", "revoked"],
  ["number", 0],
  ["object whose has() throws", throwingHas],
];
for (const [label, bad] of INVALID) {
  test(`W1-REVOKE-NEG invalid revocation data (${label}) fails closed in single-signer verification`, () => {
    const res = verifyAttestation(single(), k.keyId, bundleWith([k], { revokedKeyIds: bad }), ctx());
    assert.equal(res.composite, false); assert.equal(res.axes.revocation, false);
    assert.ok(res.perAxisErrors.some((e) => e.code === "REVOCATION_EVIDENCE_INVALID"), JSON.stringify(res.perAxisErrors));
    assert.ok(!res.perAxisErrors.some((e) => e.code === "KEY_REVOKED"), "invalid data must not be reported as a revoked key");
  });
  test(`W1-REVOKE-NEG invalid revocation data (${label}) fails closed in multi-signer verification (no exception)`, () => {
    const res = verifyMultiSignerReceipt(multi(), bundleWith([k, co], { revokedKeyIds: bad }), ctx());
    assert.equal(res.composite, false); assert.equal(res.revocation, false);
    assert.ok(res.receiptPerAxisErrors.some((e) => e.code === "REVOCATION_EVIDENCE_INVALID"), JSON.stringify(res.receiptPerAxisErrors));
  });
}

// D: revoked identity fails --------------------------------------------------------------------------------------------
test("W1-REVOKE-NEG revoked body issuer fails (single, multi); revoked cosigner fails (multi)", () => {
  const s = verifyAttestation(single(), k.keyId, bundleWith([k], { revokedKeyIds: new Set([serializeKeyId(k.keyId)]) }), ctx());
  assert.equal(s.composite, false); assert.ok(s.perAxisErrors.some((e) => e.code === "KEY_REVOKED"));
  const mBody = verifyMultiSignerReceipt(multi(), bundleWith([k, co], { revokedKeyIds: new Set([serializeKeyId(k.keyId)]) }), ctx());
  assert.equal(mBody.composite, false);
  const mCo = verifyMultiSignerReceipt(multi(), bundleWith([k, co], { revokedKeyIds: new Set([serializeKeyId(co.keyId)]) }), ctx());
  assert.equal(mCo.composite, false); assert.equal(mCo.revocation, false);
  assert.ok(mCo.receiptPerAxisErrors.some((e) => e.code === "KEY_REVOKED"));
});

// E: key-map presence alone does not authorize -------------------------------------------------------------------------
test("W1-TRUST-NEG key present in publicKeysByKeyId but not in authorizedIssuers: not authorized (single, multi)", () => {
  const empty = new Set<string>();
  const s = verifyAttestation(single(), k.keyId, bundleWith([k], { authorizedIssuers: [], revokedKeyIds: empty }), ctx());
  assert.equal(s.axes.authorization, false); assert.equal(s.composite, false);
  const m = verifyMultiSignerReceipt(multi(), bundleWith([k, co], { authorizedIssuers: [co.keyId], revokedKeyIds: empty }), ctx());
  assert.equal(m.authorization, false); assert.equal(m.composite, false);
});
test("W1-TRUST-NEG a bundleVersion that does not match the receipt is not authorized", () => {
  const s = verifyAttestation(single(), k.keyId, bundleWith([k], { bundleVersion: 1, revokedKeyIds: new Set<string>() }), ctx());
  assert.equal(s.axes.authorization, false); assert.equal(s.composite, false);
});
test("W1-TRUST-NEG a failed authorization or revocation does not consume replay state", () => {
  const tracker = createInMemoryReplayTracker();
  const c = { replayTracker: tracker, replayMode: "strict" as const };
  assert.equal(verifyAttestation(single(), k.keyId, bundleWith([k], { authorizedIssuers: [], revokedKeyIds: new Set<string>() }), c).axes.replay, "not_evaluated");
  assert.equal(verifyAttestation(single(), k.keyId, bundleWith([k], {}), c).axes.replay, "not_evaluated");
  assert.equal(verifyAttestation(single(), k.keyId, bundleWith([k], { revokedKeyIds: new Set<string>() }), c).composite, true, "nonce was still free");
});
