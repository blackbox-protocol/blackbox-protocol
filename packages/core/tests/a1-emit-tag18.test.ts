// SPDX-License-Identifier: Apache-2.0
// A1 TEST (NEW, NOT part of the frozen R3 test source): B.7 optional emitTag18 on the public IssuanceInput.
// Omitted / undefined / false gives the legacy untagged COSE_Sign1 byte for byte (GOLDEN_HEX was produced by the code
// BEFORE this change). true gives CBOR tag 18 (0xd2) + the same array, with a valid signature. Both forms verify under
// the matching tag policy, and the default policy still refuses the tagged form. Multi-signer issuance refuses the option.
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  ed25519PublicKey,
  issueAttestation,
  issueAttestationWithSecretKeyCleanup,
  issueMultiSignerAttestation,
  serializeKeyId,
  verifyAttestation,
} from "../src/index.ts";
import type { IssuanceInput, MultiSignerIssuanceInput, TrustAnchorBundle } from "../src/index.ts";

const GOLDEN_HEX =
  "845878a80127656e6f6e6365500708090a0b0c0d0e0f1011121314151667636f756e74657205696973737565725f69646261316973747265616d5f696461736974696d657374616d7074323032362d30362d30315430303a30303a30305a6b6b65795f76657273696f6e006e62756e646c655f76657273696f6e00a0430102035840716c3073c36a9b1ca8a2fbea49ce7d4ab12f86dc888a9aefbb87b2d8ae5fac2acf9ffffc26cda22cee79b772cd9c95b85ba2e889aad712df4b24b6318b7aee05";
const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const SK = (): Uint8Array => new Uint8Array(32).map((_, i) => i + 1);
function input(extra: Partial<IssuanceInput> = {}): IssuanceInput {
  const sk = SK();
  return {
    issuerId: "a1", keyVersion: 0, secretKey: sk, publicKey: ed25519PublicKey(SK()), nonce: new Uint8Array(16).map((_, i) => i + 7), counter: 5n,
    timestamp: "2026-06-01T00:00:00Z", bundleVersion: 0, payload: new Uint8Array([1, 2, 3]), streamId: "s", ...extra,
  };
}
const KEY = { issuerId: "a1", keyVersion: 0 };
function bundle(): TrustAnchorBundle {
  return { bundleVersion: 0, authorizedIssuers: [KEY], publicKeysByKeyId: new Map([[serializeKeyId(KEY), ed25519PublicKey(SK())]]), revokedKeyIds: new Set<string>() };
}

test("A1 emitTag18: omitted, undefined and false give the legacy untagged bytes (golden from the code before the change)", () => {
  assert.equal(hex(issueAttestation(input())), GOLDEN_HEX);
  assert.equal(hex(issueAttestation(input({ emitTag18: undefined }))), GOLDEN_HEX);
  assert.equal(hex(issueAttestation(input({ emitTag18: false }))), GOLDEN_HEX);
});
test("A1 emitTag18: true gives tag 18 (0xd2) in front of the identical array", () => {
  const tagged = issueAttestation(input({ emitTag18: true }));
  assert.equal(tagged[0], 0xd2);
  assert.equal(hex(tagged.subarray(1)), GOLDEN_HEX);
});
test("A1 emitTag18: the tagged receipt has a valid signature and verifies under tagged-only and tagged-or-untagged", () => {
  const tagged = issueAttestation(input({ emitTag18: true }));
  const only = verifyAttestation(tagged, KEY, bundle(), { coseTagPolicy: "tagged-only" });
  assert.equal(only.axes.cryptographic, true);
  assert.equal(only.composite, true);
  assert.equal(verifyAttestation(tagged, KEY, bundle(), { coseTagPolicy: "tagged-or-untagged" }).composite, true);
});
test("A1 emitTag18: the untagged receipt still verifies (default and tagged-or-untagged); the default policy still refuses the tagged form", () => {
  const untagged = issueAttestation(input());
  assert.equal(verifyAttestation(untagged, KEY, bundle()).composite, true);
  assert.equal(verifyAttestation(untagged, KEY, bundle(), { coseTagPolicy: "tagged-or-untagged" }).composite, true);
  const tagged = issueAttestation(input({ emitTag18: true }));
  assert.equal(verifyAttestation(tagged, KEY, bundle()).composite, false, "no silent acceptance of tag 18 under the default profile");
});
test("A1 emitTag18: issueAttestationWithSecretKeyCleanup honours the option and still wipes the key", () => {
  const i = input({ emitTag18: true });
  const out = issueAttestationWithSecretKeyCleanup(i);
  assert.equal(out[0], 0xd2);
  assert.ok(i.secretKey.every((b) => b === 0), "secret key buffer is zeroized");
});
test("A1 emitTag18: multi-signer issuance (COSE_Sign) refuses the option instead of ignoring it", () => {
  const bad = { ...input({ emitTag18: true }), cosigners: [] } as unknown as MultiSignerIssuanceInput;
  assert.throws(() => issueMultiSignerAttestation(bad), /emitTag18|COSE_Sign1/);
  assert.doesNotThrow(() => issueMultiSignerAttestation({ ...input(), cosigners: [] } as unknown as MultiSignerIssuanceInput));
});
