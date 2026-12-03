// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol.
// W1-REG-01b (found by the W1-REG-01 probe, 29 Nov): REGISTERED RED before any fix. verifyMultiSignerReceipt does not snapshot the
// trust-anchor bundle: it calls a caller-supplied revokedKeyIds.has() live (multi-signer-verifier.ts 435, 445, 464), so a duck-typed
// object whose has() answers false is accepted as revocation evidence ("nothing revoked") and the receipt verifies. The single-signer
// path refuses the same object before any caller function runs (identity-binding.ts copier; C2-26, Chair ruling 3). Expected after a
// fix (to be ruled): not accepted (composite false, revocation false, REVOCATION_EVIDENCE_INVALID or a refusal) and the caller's has()
// never runs. Synthetic keys only.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createInMemoryReplayTracker, ed25519PublicKey, issueMultiSignerAttestation, serializeKeyId, verifyMultiSignerReceipt } from "../src/index.ts";
import type { KeyId, TrustAnchorBundle } from "../src/index.ts";

const key = (seed: number, issuerId: string) => { const secretKey = new Uint8Array(32).map((_, i) => (seed * 7 + i + 3) & 0xff); return { secretKey, publicKey: ed25519PublicKey(secretKey), keyId: { issuerId, keyVersion: 0 } as KeyId }; };
const k = key(1, "w1reg-iss"), co = key(2, "w1reg-co");
const NONCE = new Uint8Array(16).map((_, i) => (17 + i * 5) & 0xff);
const receipt = () => issueMultiSignerAttestation({ issuerId: k.keyId.issuerId, keyVersion: 0, secretKey: k.secretKey, publicKey: k.publicKey, nonce: NONCE, counter: 1n,
  timestamp: "2026-06-01T00:00:00Z", bundleVersion: 0, payload: new Uint8Array([3]), streamId: "w1reg", cosigners: [{ issuerId: co.keyId.issuerId, keyVersion: 0, secretKey: co.secretKey, publicKey: co.publicKey }] });
const bundle = (revokedKeyIds: unknown) => ({ bundleVersion: 0, authorizedIssuers: [k.keyId, co.keyId], publicKeysByKeyId: new Map([[serializeKeyId(k.keyId), k.publicKey], [serializeKeyId(co.keyId), co.publicKey]]), revokedKeyIds }) as unknown as TrustAnchorBundle;
const ctx = () => ({ replayTracker: createInMemoryReplayTracker(), replayMode: "strict" as const });

test("W1-REG-01b control: a genuine empty Set verifies; a genuine Set revoking the cosigner fails with KEY_REVOKED", () => {
  assert.equal(verifyMultiSignerReceipt(receipt(), bundle(new Set<string>()), ctx()).composite, true);
  const r = verifyMultiSignerReceipt(receipt(), bundle(new Set([serializeKeyId(co.keyId)])), ctx());
  assert.equal(r.composite, false); assert.ok(r.receiptPerAxisErrors.some((e) => e.code === "KEY_REVOKED"));
});

test("W1-REG-01b: a duck-typed revocation object whose has() answers false is not accepted, and its has() never runs", () => {
  let calls = 0;
  const fake = { has(): boolean { calls++; return false; } };
  let composite: unknown = "threw"; let revocation: unknown = "threw";
  try { const r = verifyMultiSignerReceipt(receipt(), bundle(fake), ctx()); composite = r.composite; revocation = r.revocation; } catch { /* a refusal also satisfies "not accepted" */ }
  assert.notEqual(composite, true, "a caller-supplied has() decided the revocation axis");
  assert.notEqual(revocation, true);
  assert.equal(calls, 0, "the caller's has() ran inside verification");
});

test("W1-REG-01b: a has() that answers false for the first lookup and true afterwards cannot make the result depend on call order", () => {
  let calls = 0;
  const flip = { has(): boolean { calls++; return calls > 1; } };
  let composite: unknown = "threw";
  try { composite = verifyMultiSignerReceipt(receipt(), bundle(flip), ctx()).composite; } catch { /* refusal */ }
  assert.notEqual(composite, true);
  assert.equal(calls, 0, "the caller's has() ran inside verification");
});
