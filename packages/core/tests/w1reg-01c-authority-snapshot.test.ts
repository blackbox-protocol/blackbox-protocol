// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol. W1-REG-01c (Chair final launch directive A3, 29 Nov): authority-bearing trust inputs on the
// multi-signer path (authorizedIssuers, publicKeysByKeyId, revokedKeyIds) are read ONCE into a validated, independently owned
// snapshot used for every signer; malformed authority input fails closed as a returned result, never by throwing.
// REGISTERED (items/launch/w1reg/W1-REG-01c-REGISTRATION.md) and run red BEFORE the code change. Synthetic TEST keys only.
import { test } from "node:test";
import assert from "node:assert/strict";

import { createInMemoryReplayTracker, ed25519PublicKey, issueMultiSignerAttestation, serializeKeyId, verifyMultiSignerReceipt } from "../src/index.ts";
import type { KeyId, TrustAnchorBundle } from "../src/index.ts";

interface Key { secretKey: Uint8Array; publicKey: Uint8Array; keyId: KeyId }
function key(seed: number, issuerId: string): Key {
  const secretKey = new Uint8Array(32).map((_, i) => (seed * 11 + i + 5) & 0xff);
  return { secretKey, publicKey: ed25519PublicKey(secretKey), keyId: { issuerId, keyVersion: 0 } };
}
const NONCE = new Uint8Array(16).map((_, i) => (37 + i * 5) & 0xff);
const k = key(3, "w1c-iss");
const co = key(4, "w1c-co");
const stranger = key(5, "w1c-stranger");
const keyMap = (keys: Key[]): Map<string, Uint8Array> => new Map(keys.map((x) => [serializeKeyId(x.keyId), x.publicKey]));
const ctx = () => ({ replayTracker: createInMemoryReplayTracker(), replayMode: "strict" as const });
function multi(): Uint8Array {
  return issueMultiSignerAttestation({ issuerId: k.keyId.issuerId, keyVersion: 0, secretKey: k.secretKey, publicKey: k.publicKey, nonce: NONCE, counter: 1n,
    timestamp: "2026-06-01T00:00:00Z", bundleVersion: 0, payload: new Uint8Array([9]), streamId: "w1c",
    cosigners: [{ issuerId: co.keyId.issuerId, keyVersion: 0, secretKey: co.secretKey, publicKey: co.publicKey }] });
}
/** A bundle whose `field` is an accessor: the first read answers `first`, every later read answers `later`. */
function withAccessor(field: "authorizedIssuers" | "publicKeysByKeyId" | "revokedKeyIds", first: unknown, later: unknown): { bundle: TrustAnchorBundle; reads: () => number } {
  let n = 0;
  const b: Record<string, unknown> = { bundleVersion: 0, authorizedIssuers: [k.keyId, co.keyId], publicKeysByKeyId: keyMap([k, co]), revokedKeyIds: new Set<string>() };
  delete b[field];
  Object.defineProperty(b, field, { enumerable: true, get: () => { n += 1; return n === 1 ? first : later; } });
  return { bundle: b as unknown as TrustAnchorBundle, reads: () => n };
}

test("W1C-0 control: a valid two-signer receipt with a genuine bundle verifies (composite true)", () => {
  const r = verifyMultiSignerReceipt(multi(), { bundleVersion: 0, authorizedIssuers: [k.keyId, co.keyId], publicKeysByKeyId: keyMap([k, co]), revokedKeyIds: new Set<string>() } as unknown as TrustAnchorBundle, ctx());
  assert.equal(r.composite, true);
});

test("W1C-1 authorizedIssuers is read once: an accessor that authorizes on the first read and authorizes nobody afterwards runs once; one trust state decides", () => {
  const { bundle, reads } = withAccessor("authorizedIssuers", [k.keyId, co.keyId], []);
  const r = verifyMultiSignerReceipt(multi(), bundle, ctx());
  assert.equal(reads(), 1, `authorizedIssuers read ${reads()} times`);
  assert.equal(r.composite, true, JSON.stringify(r.receiptPerAxisErrors));
});

test("W1C-2 publicKeysByKeyId is read once for every signer: an accessor whose later reads swap the cosigner key runs once; both signers use the same key map", () => {
  const swapped = new Map(keyMap([k, co])); swapped.set(serializeKeyId(co.keyId), stranger.publicKey);
  const { bundle, reads } = withAccessor("publicKeysByKeyId", keyMap([k, co]), swapped);
  const r = verifyMultiSignerReceipt(multi(), bundle, ctx());
  assert.equal(reads(), 1, `publicKeysByKeyId read ${reads()} times`);
  assert.equal(r.composite, true, JSON.stringify(r.perSigner.map((p) => p.perAxisErrors)));
});

test("W1C-3 the snapshot is independently owned: changing the caller's Map entry bytes and authorizedIssuers array from the replay callback does not change this verification's trust state", () => {
  const keys = keyMap([k, co]); const issuers = [k.keyId, co.keyId];
  const tracker = createInMemoryReplayTracker();
  const hostile = { recordReplayAttempt: (...a: Parameters<typeof tracker.recordReplayAttempt>) => { keys.get(serializeKeyId(co.keyId))!.fill(0); issuers.length = 0; return tracker.recordReplayAttempt(...a); } };
  const r = verifyMultiSignerReceipt(multi(), { bundleVersion: 0, authorizedIssuers: issuers, publicKeysByKeyId: keys, revokedKeyIds: new Set<string>() } as unknown as TrustAnchorBundle,
    { replayTracker: hostile as typeof tracker, replayMode: "strict" as const });
  assert.equal(r.authorization, true);
  assert.ok(r.perSigner.every((p) => p.cryptographic), "a signer's key changed during verification");
});

test("W1C-4 malformed authority input on the multi-signer path fails closed as a RETURNED result (no exception): key map as an array of entries, a getter-bearing key map, authorizedIssuers not an array", () => {
  const base = { bundleVersion: 0, authorizedIssuers: [k.keyId, co.keyId], publicKeysByKeyId: keyMap([k, co]), revokedKeyIds: new Set<string>() };
  let getterRuns = 0;
  const cases: Array<[string, Record<string, unknown>]> = [
    ["publicKeysByKeyId as an array of entries", { ...base, publicKeysByKeyId: [[serializeKeyId(k.keyId), k.publicKey], [serializeKeyId(co.keyId), co.publicKey]] }],
    ["publicKeysByKeyId with a getter", { ...base, publicKeysByKeyId: { get [serializeKeyId(k.keyId)]() { getterRuns += 1; return k.publicKey; } } }],
    ["authorizedIssuers as a string", { ...base, authorizedIssuers: "w1c-iss:0" }],
  ];
  for (const [label, b] of cases) {
    let r: ReturnType<typeof verifyMultiSignerReceipt> | undefined;
    assert.doesNotThrow(() => { r = verifyMultiSignerReceipt(multi(), b as unknown as TrustAnchorBundle, ctx()); }, label);
    assert.equal(r!.composite, false, label);
    assert.equal(r!.authorization, false, label);
  }
  assert.equal(getterRuns, 0, "a key-map getter ran");
});

test("W1C-5 a revokedKeyIds accessor that revokes the cosigner on the first read only: read once, composite false (KEY_REVOKED); never accepted", () => {
  const { bundle, reads } = withAccessor("revokedKeyIds", new Set([serializeKeyId(co.keyId)]), new Set<string>());
  const r = verifyMultiSignerReceipt(multi(), bundle, ctx());
  assert.equal(reads(), 1, `revokedKeyIds read ${reads()} times`);
  assert.equal(r.composite, false);
  assert.ok(r.receiptPerAxisErrors.some((e) => e.code === "KEY_REVOKED"), JSON.stringify(r.receiptPerAxisErrors));
});
