// SPDX-License-Identifier: Apache-2.0
// Direct tests added for ULTRA-1 Phase 2 (item 1). Each one targets a behaviour that a planted change could alter without any earlier test in the
// item-1 set failing: every field of the chain commitment, the two monotonicity comparisons of the temporal axis, and the bundle version.
import assert from "node:assert/strict";
import { test } from "node:test";

import { ed25519PublicKey, issueAttestation, receiptContentHash, serializeKeyId, verifyAttestation } from "../src/index.ts";
import type { IssuanceInput, TrustAnchorBundle } from "../src/index.ts";

const secretKey = new Uint8Array(32).map((_, i) => (i * 3 + 1) & 0xff);
const publicKey = ed25519PublicKey(secretKey);
const nonce = new Uint8Array(16).map((_, i) => (i + 40) & 0xff);
const BASE: IssuanceInput = {
  issuerId: "u1-issuer", keyVersion: 0, secretKey, publicKey, nonce, counter: 5n, timestamp: "2026-06-01T00:00:00Z", bundleVersion: 0,
  payload: new Uint8Array([1, 2, 3, 4]), streamId: "u1-stream", receiptKind: "event",
};
const issue = (over: Partial<IssuanceInput> = {}): Uint8Array => issueAttestation({ ...BASE, ...over });
const hex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

test("U-I1-1 receiptContentHash commits to every field of the chain commitment: a change of any one of them changes the hash", () => {
  const base = hex(receiptContentHash(issue()));
  const variants: Array<[string, Partial<IssuanceInput>]> = [
    ["timestamp", { timestamp: "2026-06-01T00:00:01Z" }],
    ["counter", { counter: 6n }],
    ["payload", { payload: new Uint8Array([1, 2, 3, 5]) }],
    ["payload length", { payload: new Uint8Array([1, 2, 3, 4, 0]) }],
    ["issuer id", { issuerId: "u1-issuer-b" }],
    ["key version", { keyVersion: 1 }],
    ["stream id", { streamId: "u1-stream-b" }],
    ["receipt kind", { receiptKind: "other" }],
    ["nonce", { nonce: new Uint8Array(16).map((_, i) => (i + 41) & 0xff) }],
    ["prev hash", { prevHash: new Uint8Array(32).fill(7) }],
  ];
  const seen = new Set<string>([base]);
  for (const [name, over] of variants) {
    const h = hex(receiptContentHash(issue(over)));
    assert.notEqual(h, base, `a change of ${name} must change the content hash`);
    assert.ok(!seen.has(h), `${name} collides with another variant`);
    seen.add(h);
  }
});

function bundle(bundleVersion = 0): TrustAnchorBundle {
  const keyId = { issuerId: BASE.issuerId, keyVersion: 0 };
  return { bundleVersion, authorizedIssuers: [keyId], publicKeysByKeyId: new Map([[serializeKeyId(keyId), publicKey]]), revokedKeyIds: new Set<string>() };
}
const signerId = { issuerId: BASE.issuerId, keyVersion: 0 };
const keyStr = serializeKeyId(signerId);

test("U-I1-2 temporal axis: a counter equal to the last seen one fails, one above passes", () => {
  const r = issue({ counter: 5n });
  assert.equal(verifyAttestation(r, signerId, bundle(), { lastSeenCounterByKeyId: new Map([[keyStr, 5n]]) }).axes.temporal, false);
  assert.equal(verifyAttestation(r, signerId, bundle(), { lastSeenCounterByKeyId: new Map([[keyStr, 6n]]) }).axes.temporal, false);
  assert.equal(verifyAttestation(r, signerId, bundle(), { lastSeenCounterByKeyId: new Map([[keyStr, 4n]]) }).axes.temporal, true);
});

test("U-I1-3 temporal axis: a timestamp equal to the last seen one passes, an earlier one fails", () => {
  const r = issue({ counter: 9n, timestamp: "2026-06-01T00:00:10Z" });
  assert.equal(verifyAttestation(r, signerId, bundle(), { lastSeenTimestampByKeyId: new Map([[keyStr, "2026-06-01T00:00:10Z"]]) }).axes.temporal, true);
  assert.equal(verifyAttestation(r, signerId, bundle(), { lastSeenTimestampByKeyId: new Map([[keyStr, "2026-06-01T00:00:11Z"]]) }).axes.temporal, false);
  assert.equal(verifyAttestation(r, signerId, bundle(), { lastSeenTimestampByKeyId: new Map([[keyStr, "2026-06-01T00:00:09Z"]]) }).axes.temporal, true);
});

test("U-I1-4 authorization axis: the receipt's bundle_version must equal the bundle's, in both directions", () => {
  const r = issue({ bundleVersion: 3 });
  assert.equal(verifyAttestation(r, signerId, bundle(3)).axes.authorization, true);
  assert.equal(verifyAttestation(r, signerId, bundle(3)).composite, true);
  const low = verifyAttestation(r, signerId, bundle(2));
  assert.equal(low.axes.authorization, false);
  assert.equal(low.composite, false);
  assert.equal(verifyAttestation(r, signerId, bundle(4)).axes.authorization, false);
});
