// SPDX-License-Identifier: Apache-2.0
// C8 step 1: signer removed / signer reordered — spec-conformant, recorded as such.
//
// Black Box's own profile:
//   - SCHEMA.cddl: `signatures: [+ cose-signature-block]` — one or more blocks,
//     no order and no required set beyond what the verifier checks.
//   - THREAT-MODEL.md, "Multi-signer threshold confusion": the composite is the
//     AND of every per-signer verdict plus the receipt-level axes; the body issuer
//     must self-sign; "There is no implicit threshold logic in the substrate.
//     Integrators wanting threshold semantics must layer them on top of the
//     per-signer verdict array explicitly."
//   - RFC 9052 section 4.1: each COSE_Signature signs only the body and its own
//     sign_protected; no signature covers the other signers or their order.
// So a cosigner removed (body issuer kept) or the signers reordered still verifies,
// and that is the documented behaviour. These tests pin it, and pin what an
// integrator layers a required-signer policy on: the per-signer array names
// exactly the signers present, in envelope order. The body issuer cannot be removed.

import { test } from "node:test";
import assert from "node:assert/strict";

import { ed25519PublicKey, parseCoseSign, buildCoseSign, serializeKeyId, verifyMultiSignerReceipt } from "../src/index.ts";
import type { KeyId, TrustAnchorBundle } from "../src/index.ts";
// S8-28 step 5: the internal legacy entry (stream ID optional); listed in packages/core/LEGACY-ISSUANCE-CALLERS.md
import { issueMultiSignerAttestation } from "../src/index.ts";

const key = (seed: number) => new Uint8Array(32).map((_, i) => (seed * 17 + i) & 0xff);
const A = { id: { issuerId: "body-a", keyVersion: 0 } as KeyId, sk: key(1) };
const B = { id: { issuerId: "cosigner-b", keyVersion: 0 } as KeyId, sk: key(2) };
const C = { id: { issuerId: "cosigner-c", keyVersion: 0 } as KeyId, sk: key(3) };

const bundle: TrustAnchorBundle = {
  bundleVersion: 0,
  authorizedIssuers: [A.id, B.id, C.id],
  publicKeysByKeyId: new Map([A, B, C].map((k) => [serializeKeyId(k.id), ed25519PublicKey(k.sk)])),
  revokedKeyIds: new Set<string>(),
};

const receipt = issueMultiSignerAttestation({
  issuerId: A.id.issuerId,
  keyVersion: 0,
  secretKey: A.sk,
  publicKey: ed25519PublicKey(A.sk),
  nonce: new Uint8Array(16).fill(4),
  counter: 0n,
  timestamp: "2026-11-15T00:00:00Z",
  bundleVersion: 0,
  payload: new Uint8Array([7, 7]),
  streamId: "c8-signer-set",
  cosigners: [B, C].map((k) => ({ issuerId: k.id.issuerId, keyVersion: 0, secretKey: k.sk, publicKey: ed25519PublicKey(k.sk) })),
});

function rebuild(pick: (sigs: ReturnType<typeof parseCoseSign>["signatures"]) => ReturnType<typeof parseCoseSign>["signatures"]): Uint8Array {
  const env = parseCoseSign(receipt);
  return buildCoseSign(env.bodyProtectedHeaders, env.payload, pick(env.signatures));
}

const ids = (r: ReturnType<typeof verifyMultiSignerReceipt>) => r.perSigner.map((p) => p.signerKeyId.issuerId);

test("control: the three-signer receipt verifies", () => {
  const r = verifyMultiSignerReceipt(receipt, bundle);
  assert.equal(r.composite, true);
  assert.deepEqual(ids(r), ["body-a", "cosigner-b", "cosigner-c"]);
});

test("cosigner removed: still verifies (spec-conformant; no threshold in core), and the verdict array shows only the signers present", () => {
  const r = verifyMultiSignerReceipt(rebuild((s) => [s[0]!, s[2]!]), bundle);
  assert.equal(r.composite, true);
  assert.deepEqual(ids(r), ["body-a", "cosigner-c"]);
});

test("signers reordered: still verifies (no signature covers order), and the verdict array shows the new order", () => {
  const r = verifyMultiSignerReceipt(rebuild((s) => [s[2]!, s[0]!, s[1]!]), bundle);
  assert.equal(r.composite, true);
  assert.deepEqual(ids(r), ["cosigner-c", "body-a", "cosigner-b"]);
});

test("the body issuer cannot be removed: BODY_ISSUER_NOT_SIGNED", () => {
  const r = verifyMultiSignerReceipt(rebuild((s) => [s[1]!, s[2]!]), bundle);
  assert.equal(r.composite, false);
  assert.ok(r.perSigner.every((p) => p.perAxisErrors.some((e) => e.code === "BODY_ISSUER_NOT_SIGNED")));
});
