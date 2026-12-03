// SPDX-License-Identifier: Apache-2.0
// ES256 (-7) / ESP256 (-9) signers in multi-signer (COSE_Sign) receipts. Written before the implementation (item #29, step 2c).
// Throwaway test keys only, generated per run.
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  buildCoseSign,
  buildMultiSignerSigStructure,
  buildProtectedHeadersBytes,
  buildSignerProtectedHeadersBytes,
  ed25519PublicKey,
  ed25519Sign,
  ES256_ALG,
  ESP256_ALG,
  EDDSA_ALG,
  IssuanceError,
  parseCoseSign,
  parseSignerProtectedHeaders,
  serializeKeyId,
  verifyMultiSignerReceipt,
} from "../src/index.ts";
import type { KeyId, SignerKeyInput, TrustAnchorBundle } from "../src/index.ts";
import { es256GenerateKeyPair } from "../src/es256-node.ts";
import { cosignMixedAttestation, issueMixedMultiSignerAttestation, issueMultiSignerAttestation } from "../src/index.ts";

const BASE = {
  nonce: new Uint8Array(16).fill(3),
  counter: 1n,
  timestamp: "2026-06-01T00:00:00Z",
  bundleVersion: 0,
  payload: new Uint8Array([10, 20, 30, 40]),
  streamId: "es256-ms-tests",
};
const A: KeyId = { issuerId: "body-a", keyVersion: 0 };
const B: KeyId = { issuerId: "cosigner-b", keyVersion: 0 };
const C: KeyId = { issuerId: "cosigner-c", keyVersion: 1 };

function edSigner(id: KeyId, seed: number): { signer: SignerKeyInput; publicKey: Uint8Array } {
  const secretKey = new Uint8Array(32).map((_, i) => (i + seed) & 0xff);
  const publicKey = ed25519PublicKey(secretKey);
  return { signer: { kind: "ed25519", issuerId: id.issuerId, keyVersion: id.keyVersion, secretKey, publicKey }, publicKey };
}
function esSigner(id: KeyId, alg?: number): { signer: SignerKeyInput; publicKey: Uint8Array } {
  const kp = es256GenerateKeyPair();
  return {
    signer: { kind: "p256", issuerId: id.issuerId, keyVersion: id.keyVersion, publicKey: kp.publicKey, sign: kp.sign, ...(alg !== undefined ? { alg } : {}) },
    publicKey: kp.publicKey,
  };
}
function bundle(entries: ReadonlyArray<[KeyId, Uint8Array]>, extra?: { revoked?: ReadonlyArray<KeyId> }): TrustAnchorBundle {
  return {
    bundleVersion: 0,
    authorizedIssuers: [entries[0]![0]],
    publicKeysByKeyId: new Map(entries.map(([k, v]) => [serializeKeyId(k), v])),
    revokedKeyIds: new Set<string>((extra?.revoked ?? []).map(serializeKeyId)),
  };
}

test("mixed signers: Ed25519 body + ES256 cosigner + ESP256 cosigner all verify per signer and as a receipt", () => {
  const a = edSigner(A, 1);
  const b = esSigner(B);
  const c = esSigner(C, ESP256_ALG);
  const bytes = issueMixedMultiSignerAttestation({ ...BASE, signer: a.signer, cosigners: [b.signer, c.signer] });
  const r = verifyMultiSignerReceipt(bytes, bundle([[A, a.publicKey], [B, b.publicKey], [C, c.publicKey]]));
  assert.equal(r.composite, true, JSON.stringify(r));
  assert.equal(r.perSigner.length, 3);
  assert.ok(r.perSigner.every((p) => p.cryptographic && p.semantic));
  const env = parseCoseSign(bytes);
  assert.deepEqual(env.signatures.map((s) => parseSignerProtectedHeaders(s.signProtectedHeaders).alg), [EDDSA_ALG, ES256_ALG, ESP256_ALG]);
});

test("ES256 body issuer with an Ed25519 cosigner, and an all-ES256 receipt, verify", () => {
  const a = esSigner(A);
  const b = edSigner(B, 40);
  const r1 = verifyMultiSignerReceipt(
    issueMixedMultiSignerAttestation({ ...BASE, signer: a.signer, cosigners: [b.signer] }),
    bundle([[A, a.publicKey], [B, b.publicKey]]),
  );
  assert.equal(r1.composite, true, JSON.stringify(r1));
  const c = esSigner(B);
  const r2 = verifyMultiSignerReceipt(
    issueMixedMultiSignerAttestation({ ...BASE, signer: a.signer, cosigners: [c.signer] }),
    bundle([[A, a.publicKey], [B, c.publicKey]]),
  );
  assert.equal(r2.composite, true, JSON.stringify(r2));
});

test("an all-Ed25519 receipt from the mixed issuer is byte-identical to the existing issuer output", () => {
  const a = edSigner(A, 5);
  const b = edSigner(B, 70);
  const mixed = issueMixedMultiSignerAttestation({ ...BASE, signer: a.signer, cosigners: [b.signer] });
  const sk = (s: SignerKeyInput): Uint8Array => (s as Extract<SignerKeyInput, { kind: "ed25519" }>).secretKey;
  const legacy = issueMultiSignerAttestation({
    ...BASE, issuerId: A.issuerId, keyVersion: A.keyVersion, secretKey: sk(a.signer), publicKey: a.publicKey,
    cosigners: [{ issuerId: B.issuerId, keyVersion: B.keyVersion, secretKey: sk(b.signer), publicKey: b.publicKey }],
  });
  assert.deepEqual(Array.from(mixed), Array.from(legacy));
});

test("tampering: a changed payload fails every signer; a flipped ES256 signature fails only that signer", () => {
  const a = edSigner(A, 9);
  const b = esSigner(B);
  const bytes = issueMixedMultiSignerAttestation({ ...BASE, signer: a.signer, cosigners: [b.signer] });
  const bd = bundle([[A, a.publicKey], [B, b.publicKey]]);
  const env = parseCoseSign(bytes);
  // payload byte flipped: rebuild with the same signature blocks
  const badPayload = Uint8Array.from(env.payload); badPayload[0] = (badPayload[0] ?? 0) ^ 1;
  const t1 = buildCoseSign(env.bodyProtectedHeaders, badPayload, env.signatures);
  const r1 = verifyMultiSignerReceipt(t1, bd);
  assert.equal(r1.composite, false);
  assert.ok(r1.perSigner.every((p) => p.cryptographic === false));
  // ES256 cosigner signature bit flipped
  const sigs = env.signatures.map((s, i) => (i === 1 ? { ...s, signature: Uint8Array.from(s.signature).map((x, k) => (k === 7 ? x ^ 1 : x)) } : s));
  const r2 = verifyMultiSignerReceipt(buildCoseSign(env.bodyProtectedHeaders, env.payload, sigs), bd);
  assert.equal(r2.composite, false);
  assert.deepEqual(r2.perSigner.map((p) => p.cryptographic), [true, false]);
  assert.ok(r2.perSigner[1]!.perAxisErrors.some((e) => e.code === "SIGNATURE_INVALID" && /ES256/.test(e.message)));
});

test("key-form confusion per signer: an ES256 signer against a 32-byte key, and an EdDSA signer against a 65-byte key, both fail", () => {
  const a = edSigner(A, 2);
  const b = esSigner(B);
  const bytes = issueMixedMultiSignerAttestation({ ...BASE, signer: a.signer, cosigners: [b.signer] });
  const edKeyForB = ed25519PublicKey(new Uint8Array(32).map((_, i) => i + 100));
  const r1 = verifyMultiSignerReceipt(bytes, bundle([[A, a.publicKey], [B, edKeyForB]]));
  assert.deepEqual(r1.perSigner.map((p) => p.cryptographic), [true, false]);
  const otherP256 = esSigner(A).publicKey;
  const r2 = verifyMultiSignerReceipt(bytes, bundle([[A, otherP256], [B, b.publicKey]]));
  assert.deepEqual(r2.perSigner.map((p) => p.cryptographic), [false, true]);
  assert.equal(r2.composite, false);
});

test("body alg must equal the body issuer's own signer alg; an unknown signer alg fails the semantic axis", () => {
  const a = edSigner(A, 3);
  // body header says ES256 but the body issuer signs with EdDSA
  const body = buildProtectedHeadersBytes({ alg: ES256_ALG, issuerId: A.issuerId, keyVersion: 0, nonce: BASE.nonce, counter: 1n, timestamp: BASE.timestamp, bundleVersion: 0, streamId: "s828-fixture" }); // S8-28: the exported builder requires a stream ID
  const sp = buildSignerProtectedHeadersBytes({ alg: EDDSA_ALG, issuerId: A.issuerId, keyVersion: 0 });
  const sig = ed25519Sign(buildMultiSignerSigStructure(body, sp, BASE.payload), (a.signer as Extract<SignerKeyInput, { kind: "ed25519" }>).secretKey);
  const env = buildCoseSign(body, BASE.payload, [{ signProtectedHeaders: sp, signUnprotectedHeaders: new Map(), signature: sig }]);
  const r = verifyMultiSignerReceipt(env, bundle([[A, a.publicKey]]));
  assert.equal(r.composite, false);
  assert.ok(r.perSigner[0]!.perAxisErrors.some((e) => e.axis === "semantic" && /alg/.test(e.message)));
  // alg -35 cannot be put into sign_protected
  assert.throws(() => buildSignerProtectedHeadersBytes({ alg: -35, issuerId: "x", keyVersion: 0 }));
});

test("a revoked ES256 cosigner fails the revocation axis; an unlisted body issuer fails authorization", () => {
  const a = edSigner(A, 4);
  const b = esSigner(B);
  const bytes = issueMixedMultiSignerAttestation({ ...BASE, signer: a.signer, cosigners: [b.signer] });
  const r1 = verifyMultiSignerReceipt(bytes, bundle([[A, a.publicKey], [B, b.publicKey]], { revoked: [B] }));
  assert.equal(r1.revocation, false);
  assert.equal(r1.composite, false);
  const unlisted: TrustAnchorBundle = { ...bundle([[A, a.publicKey], [B, b.publicKey]]), authorizedIssuers: [B] };
  assert.equal(verifyMultiSignerReceipt(bytes, unlisted).authorization, false);
});

test("cosignMixedAttestation appends an ES256 cosigner, keeps earlier blocks byte for byte, and refuses a duplicate signer", () => {
  const a = edSigner(A, 6);
  const b = esSigner(B);
  const c = esSigner(C);
  const first = issueMixedMultiSignerAttestation({ ...BASE, signer: a.signer });
  const second = cosignMixedAttestation(first, b.signer);
  const third = cosignMixedAttestation(second, c.signer);
  const e1 = parseCoseSign(first); const e3 = parseCoseSign(third);
  assert.equal(e3.signatures.length, 3);
  assert.deepEqual(Array.from(e3.signatures[0]!.signature), Array.from(e1.signatures[0]!.signature));
  assert.deepEqual(Array.from(e3.bodyProtectedHeaders), Array.from(e1.bodyProtectedHeaders));
  const r = verifyMultiSignerReceipt(third, bundle([[A, a.publicKey], [B, b.publicKey], [C, c.publicKey]]));
  assert.equal(r.composite, true, JSON.stringify(r));
  assert.throws(() => cosignMixedAttestation(third, b.signer), IssuanceError);
});

test("mixed issuer refusals: wrong public key for the signer, bad signature length, bad curve point, duplicate id, bad alg", () => {
  const a = edSigner(A, 8);
  const good = esSigner(B);
  const p = good.signer as Extract<SignerKeyInput, { kind: "p256" }>;
  const other = es256GenerateKeyPair();
  assert.throws(() => issueMixedMultiSignerAttestation({ ...BASE, signer: a.signer, cosigners: [{ ...p, sign: other.sign }] }), IssuanceError);
  assert.throws(() => issueMixedMultiSignerAttestation({ ...BASE, signer: a.signer, cosigners: [{ ...p, sign: () => new Uint8Array(63) }] }), IssuanceError);
  assert.throws(() => issueMixedMultiSignerAttestation({ ...BASE, signer: a.signer, cosigners: [{ ...p, publicKey: new Uint8Array(65) }] }), IssuanceError);
  assert.throws(() => issueMixedMultiSignerAttestation({ ...BASE, signer: a.signer, cosigners: [{ ...p, issuerId: A.issuerId, keyVersion: A.keyVersion }] }), IssuanceError);
  assert.throws(() => issueMixedMultiSignerAttestation({ ...BASE, signer: a.signer, cosigners: [{ ...p, alg: EDDSA_ALG }] }), IssuanceError);
  assert.throws(() => issueMixedMultiSignerAttestation({ ...BASE, nonce: new Uint8Array(15), signer: a.signer }), IssuanceError);
});
