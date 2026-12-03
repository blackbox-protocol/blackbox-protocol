// SPDX-License-Identifier: Apache-2.0
// C8 step 1: closed protected-header schema.
//
// SCHEMA.cddl defines body-protected-headers-map and signer-protected-headers-map
// as closed CDDL maps (no `* key => any` member), README's semantic axis checks
// "a closed schema", and THREAT-MODEL.md "Schema validation" says protected and
// signer-protected headers undergo closed-schema validation with unknown keys
// rejected. RFC 9052 alone would let unknown labels be ignored unless listed in
// "crit"; this substrate's own profile is stricter, so a correctly signed receipt
// that carries any label outside the schema must fail the semantic axis.

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  buildCoseSign,
  buildCoseSign1,
  buildMultiSignerSigStructure,
  buildSigStructure,
  buildSignerProtectedHeadersBytes,
  cborEncodeDeterministic,
  ed25519PublicKey,
  ed25519Sign,
  EDDSA_ALG,
  parseProtectedHeaders,
  parseSignerProtectedHeaders,
  serializeKeyId,
  verifyAttestation,
  verifyMultiSignerReceipt,
} from "../src/index.ts";
import type { CborKey, CborValue, KeyId, TrustAnchorBundle } from "../src/index.ts";

const SK = new Uint8Array(32).map((_, i) => (i * 7 + 3) & 0xff);
const PK = ed25519PublicKey(SK);
const SK2 = new Uint8Array(32).map((_, i) => (i * 11 + 5) & 0xff);
const PK2 = ed25519PublicKey(SK2);
const BODY: KeyId = { issuerId: "issuer-a", keyVersion: 0 };
const COSIGNER: KeyId = { issuerId: "cosigner-b", keyVersion: 0 };
const PAYLOAD = new Uint8Array([1, 2, 3, 4]);

const bundle: TrustAnchorBundle = {
  bundleVersion: 1,
  authorizedIssuers: [BODY, COSIGNER],
  publicKeysByKeyId: new Map([
    [serializeKeyId(BODY), PK],
    [serializeKeyId(COSIGNER), PK2],
  ]),
  revokedKeyIds: new Set<string>(),
};

function bodyMap(extra?: [CborKey, CborValue]): Map<CborKey, CborValue> {
  const m = new Map<CborKey, CborValue>();
  m.set(1, EDDSA_ALG);
  m.set("issuer_id", BODY.issuerId);
  m.set("key_version", BODY.keyVersion);
  m.set("nonce", new Uint8Array(16).fill(9));
  m.set("counter", 0n);
  m.set("timestamp", "2026-11-15T00:00:00Z");
  m.set("bundle_version", 1);
  if (extra) m.set(extra[0], extra[1]);
  return m;
}

function signerMap(id: KeyId, extra?: [CborKey, CborValue]): Map<CborKey, CborValue> {
  const m = new Map<CborKey, CborValue>();
  m.set(1, EDDSA_ALG);
  m.set("issuer_id", id.issuerId);
  m.set("key_version", id.keyVersion);
  if (extra) m.set(extra[0], extra[1]);
  return m;
}

// A COSE_Sign1 receipt whose protected map is exactly `m`, correctly signed.
function sign1(m: Map<CborKey, CborValue>): Uint8Array {
  const prot = cborEncodeDeterministic(m);
  return buildCoseSign1(prot, PAYLOAD, ed25519Sign(buildSigStructure(prot, PAYLOAD), SK));
}

// A COSE_Sign receipt (body issuer + one cosigner), every signature correct.
function signMulti(body: Map<CborKey, CborValue>, cosignerExtra?: [CborKey, CborValue]): Uint8Array {
  const bodyProt = cborEncodeDeterministic(body);
  const s1 = cborEncodeDeterministic(signerMap(BODY));
  const s2 = cborEncodeDeterministic(signerMap(COSIGNER, cosignerExtra));
  return buildCoseSign(bodyProt, PAYLOAD, [
    { signProtectedHeaders: s1, signUnprotectedHeaders: new Map(), signature: ed25519Sign(buildMultiSignerSigStructure(bodyProt, s1, PAYLOAD), SK) },
    { signProtectedHeaders: s2, signUnprotectedHeaders: new Map(), signature: ed25519Sign(buildMultiSignerSigStructure(bodyProt, s2, PAYLOAD), SK2) },
  ]);
}

test("control: a schema-exact single-signer receipt passes every axis", () => {
  const r = verifyAttestation(sign1(bodyMap()), BODY, bundle);
  assert.equal(r.composite, true);
  assert.equal(r.axes.semantic, true);
});

for (const extra of [
  [99, 1],
  ["extra_field", "x"],
  [4, new Uint8Array([1])],
] as Array<[CborKey, CborValue]>) {
  test(`single-signer: unknown protected label ${String(extra[0])} fails the semantic axis although the signature is correct`, () => {
    const r = verifyAttestation(sign1(bodyMap(extra)), BODY, bundle);
    assert.equal(r.axes.cryptographic, true, "the signature itself is valid");
    assert.equal(r.axes.semantic, false);
    assert.equal(r.composite, false);
  });
}

test("parseProtectedHeaders names the unknown label", () => {
  assert.throws(() => parseProtectedHeaders(cborEncodeDeterministic(bodyMap([99, 1]))), /unknown protected-header label 99/);
});

test("control: a schema-exact multi-signer receipt passes", () => {
  const r = verifyMultiSignerReceipt(signMulti(bodyMap()), bundle);
  assert.equal(r.composite, true);
});

test("multi-signer: an unknown label in the body protected headers fails every signer's semantic axis", () => {
  const r = verifyMultiSignerReceipt(signMulti(bodyMap([99, 1])), bundle);
  assert.equal(r.composite, false);
  assert.equal(r.perSigner.length, 2);
  assert.ok(r.perSigner.every((p) => p.semantic === false));
});

test("multi-signer: an unknown label in one signer's protected headers fails that signer", () => {
  const r = verifyMultiSignerReceipt(signMulti(bodyMap(), ["role", "witness"]), bundle);
  assert.equal(r.composite, false);
  assert.equal(r.perSigner[0]?.semantic, true);
  assert.equal(r.perSigner[1]?.semantic, false);
});

test("parseSignerProtectedHeaders names the unknown label", () => {
  assert.throws(() => parseSignerProtectedHeaders(cborEncodeDeterministic(signerMap(COSIGNER, ["role", "w"]))), /unknown sign_protected label role/);
});

test("the builders still emit only schema labels (round trip unchanged)", () => {
  const b = buildSignerProtectedHeadersBytes({ alg: EDDSA_ALG, issuerId: "x", keyVersion: 0 });
  assert.deepEqual(parseSignerProtectedHeaders(b), { alg: EDDSA_ALG, issuerId: "x", keyVersion: 0 });
});
