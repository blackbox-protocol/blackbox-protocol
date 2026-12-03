// SPDX-License-Identifier: Apache-2.0
// Direct tests added for ULTRA-1 Phase 2 (item 2). The earlier tests reach the tag policy through verifyAttestation, which always names a policy;
// these call the parser itself without any option, which is where a wrong default would show.
import assert from "node:assert/strict";
import { test } from "node:test";

import { CoseSign1ParseError, ed25519PublicKey, issueAttestation, parseCoseSign1 } from "../src/index.ts";
import type { IssuanceInput } from "../src/index.ts";

const secretKey = new Uint8Array(32).map((_, i) => (i * 7 + 2) & 0xff);
const input: IssuanceInput = {
  issuerId: "u2-issuer", keyVersion: 0, secretKey, publicKey: ed25519PublicKey(secretKey), nonce: new Uint8Array(16).fill(9), counter: 1n,
  timestamp: "2026-06-01T00:00:00Z", bundleVersion: 0, payload: new Uint8Array([0xa0]), streamId: "u2",
};

test("U-I2-1 parseCoseSign1 with no options: an untagged envelope parses and a tag-18 envelope is refused (default profile is untagged-only)", () => {
  const untagged = issueAttestation(input);
  const tagged = issueAttestation({ ...input, emitTag18: true });
  assert.equal(tagged[0], 0xd2);
  assert.equal(untagged[0] === 0xd2, false);
  assert.equal(parseCoseSign1(untagged).signature.length, 64);
  assert.throws(() => parseCoseSign1(tagged), CoseSign1ParseError);
  assert.throws(() => parseCoseSign1(tagged, {}), CoseSign1ParseError);
  assert.equal(parseCoseSign1(tagged, { tagPolicy: "tagged-or-untagged" }).signature.length, 64);
  assert.equal(parseCoseSign1(tagged, { tagPolicy: "tagged-only" }).signature.length, 64);
  assert.throws(() => parseCoseSign1(untagged, { tagPolicy: "tagged-only" }), CoseSign1ParseError);
});

test("U-I2-2 multi-signer receipt: a counter equal to the last seen one fails the temporal axis, a lower last seen counter passes", async () => {
  const { issueMultiSignerAttestation, verifyMultiSignerReceipt, serializeKeyId } = await import("../src/index.ts");
  const keyId = { issuerId: "u2-issuer", keyVersion: 0 };
  const receipt = issueMultiSignerAttestation({
    issuerId: keyId.issuerId, keyVersion: 0, secretKey, publicKey: ed25519PublicKey(secretKey), nonce: new Uint8Array(16).fill(4), counter: 5n,
    timestamp: "2026-06-01T00:00:00Z", bundleVersion: 0, payload: new Uint8Array([0xa0]), streamId: "u2",
  });
  const bundle = { bundleVersion: 0, authorizedIssuers: [keyId], publicKeysByKeyId: new Map([[serializeKeyId(keyId), ed25519PublicKey(secretKey)]]), revokedKeyIds: new Set<string>() };
  const k = serializeKeyId(keyId);
  assert.equal(verifyMultiSignerReceipt(receipt, bundle, { lastSeenCounterByKeyId: new Map([[k, 5n]]) }).temporal, false);
  assert.equal(verifyMultiSignerReceipt(receipt, bundle, { lastSeenCounterByKeyId: new Map([[k, 4n]]) }).temporal, true);
  assert.equal(verifyMultiSignerReceipt(receipt, bundle).composite, true);
});
