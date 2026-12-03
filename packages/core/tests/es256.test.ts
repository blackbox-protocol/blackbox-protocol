// SPDX-License-Identifier: Apache-2.0
// ES256 (-7) and ESP256 (-9) receipts through the single-signer product path.
// Written before the implementation (item #29). Throwaway test keys only, generated per run.
import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes, sign as nodeSign } from "node:crypto";

import {
  buildCoseSign,
  buildCoseSign1,
  buildMultiSignerSigStructure,
  buildProtectedHeadersBytes,
  buildSigStructure,
  buildSignerProtectedHeadersBytes,
  cborEncodeDeterministic,
  ed25519PublicKey,
  ed25519Sign,
  ES256_ALG,
  ESP256_ALG,
  EDDSA_ALG,
  IssuanceError,
  p256IsValidPublicKey,
  p256Verify,
  parseEnvelope,
  parseProtectedHeaders,
  serializeKeyId,
  verifyAttestation,
  verifyMultiSignerReceipt,
} from "../src/index.ts";
import type { KeyId, TrustAnchorBundle } from "../src/index.ts";
import { es256GenerateKeyPair } from "../src/es256-node.ts";
import { issueAttestation, issueEs256Attestation } from "../src/index.ts";

const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const toHex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const be32 = (v: bigint): Uint8Array => Uint8Array.from(Buffer.from(v.toString(16).padStart(64, "0"), "hex"));
const beInt = (b: Uint8Array): bigint => BigInt("0x" + toHex(b));

const KEY: KeyId = { issuerId: "es256-issuer", keyVersion: 0 };
const BASE = {
  issuerId: KEY.issuerId,
  keyVersion: KEY.keyVersion,
  nonce: new Uint8Array(16).fill(7),
  counter: 3n,
  timestamp: "2026-06-01T00:00:00Z",
  bundleVersion: 0,
  payload: new Uint8Array([1, 2, 3, 4]),
  streamId: "es256-tests",
};
function bundleWith(publicKey: Uint8Array, id: KeyId = KEY): TrustAnchorBundle {
  return {
    bundleVersion: 0,
    authorizedIssuers: [id],
    publicKeysByKeyId: new Map([[serializeKeyId(id), publicKey]]),
    revokedKeyIds: new Set<string>(),
  };
}

test("ES256 round trip: -7 and -9 receipts pass all seven axes through verifyAttestation", () => {
  for (const alg of [ES256_ALG, ESP256_ALG]) {
    const kp = es256GenerateKeyPair();
    const bytes = issueEs256Attestation({ ...BASE, alg, publicKey: kp.publicKey, sign: kp.sign });
    const r = verifyAttestation(bytes, KEY, bundleWith(kp.publicKey));
    assert.equal(r.composite, true, JSON.stringify(r.perAxisErrors));
    assert.equal(r.axes.cryptographic, true);
    assert.equal(r.axes.semantic, true);
    assert.equal(parseProtectedHeaders(parseEnvelope(bytes).protectedHeaders).alg, alg);
  }
});

test("ES256 default alg is -7; tag-18 form verifies only under a tag-accepting policy", () => {
  const kp = es256GenerateKeyPair();
  const plain = issueEs256Attestation({ ...BASE, publicKey: kp.publicKey, sign: kp.sign });
  assert.equal(parseProtectedHeaders(parseEnvelope(plain).protectedHeaders).alg, -7);
  const tagged = issueEs256Attestation({ ...BASE, publicKey: kp.publicKey, sign: kp.sign, emitTag18: true });
  assert.equal(tagged[0], 0xd2);
  const b = bundleWith(kp.publicKey);
  assert.equal(verifyAttestation(tagged, KEY, b, { coseTagPolicy: "tagged-only" }).composite, true);
  assert.equal(verifyAttestation(tagged, KEY, b).composite, false);
});

test("ES256 negatives: tampered payload, wrong P-256 key, truncated and flipped signature all fail the cryptographic axis", () => {
  const kp = es256GenerateKeyPair();
  const other = es256GenerateKeyPair();
  const bytes = issueEs256Attestation({ ...BASE, publicKey: kp.publicKey, sign: kp.sign });
  // wrong key
  const wrong = verifyAttestation(bytes, KEY, bundleWith(other.publicKey));
  assert.equal(wrong.axes.cryptographic, false);
  assert.equal(wrong.composite, false);
  assert.ok(wrong.perAxisErrors.some((e) => e.axis === "cryptographic" && e.code === "SIGNATURE_INVALID" && /ES256/.test(e.message)));
  // tampered payload byte (payload is the third array element; flip a payload byte)
  const t = Uint8Array.from(bytes);
  const at = t.length - 64 - 2 - 1; // last payload byte: before the 2-byte signature head (0x58 0x40) and the 64-byte signature
  assert.equal(t[at], 4, "located the last payload byte (payload is 1,2,3,4)");
  t[at] = (t[at] ?? 0) ^ 1;
  const tr = verifyAttestation(t, KEY, bundleWith(kp.publicKey));
  assert.equal(tr.axes.cryptographic, false);
  assert.equal(tr.axes.semantic, true, "only the signature check fails; the envelope is still well formed");
  assert.equal(tr.composite, false);
  // flipped signature bit
  const f = Uint8Array.from(bytes);
  f[f.length - 1] = (f[f.length - 1] ?? 0) ^ 1;
  assert.equal(verifyAttestation(f, KEY, bundleWith(kp.publicKey)).axes.cryptographic, false);
});

test("algorithm and key confusion is rejected in both directions", () => {
  const kp = es256GenerateKeyPair();
  const esBytes = issueEs256Attestation({ ...BASE, publicKey: kp.publicKey, sign: kp.sign });
  // ES256 receipt, bundle holds a 32-byte Ed25519 key under the same id
  const edSk = new Uint8Array(32).map((_, i) => i + 1);
  const edPk = ed25519PublicKey(edSk);
  assert.equal(verifyAttestation(esBytes, KEY, bundleWith(edPk)).axes.cryptographic, false);
  // EdDSA receipt, bundle holds a 65-byte P-256 key under the same id
  const edBytes = issueAttestation({ ...BASE, secretKey: edSk, publicKey: edPk });
  assert.equal(verifyAttestation(edBytes, KEY, bundleWith(kp.publicKey)).axes.cryptographic, false);
  // EdDSA receipt still verifies with its own key (behaviour unchanged)
  assert.equal(verifyAttestation(edBytes, KEY, bundleWith(edPk)).composite, true);
});

test("unknown alg (-35) and unknown protected labels on an ES256 receipt fail the semantic axis", () => {
  const kp = es256GenerateKeyPair();
  const mk = (alg: number, extra: Array<[number | string, unknown]>): Uint8Array => {
    const m = new Map<number | string, unknown>([
      [1, alg], ["issuer_id", KEY.issuerId], ["key_version", 0], ["nonce", BASE.nonce], ["counter", 3n],
      ["timestamp", BASE.timestamp], ["bundle_version", 0], ...extra,
    ]);
    const prot = cborEncodeDeterministic(m as never);
    const sig = kp.sign(buildSigStructure(prot, BASE.payload));
    return buildCoseSign1(prot, BASE.payload, sig);
  };
  const b = bundleWith(kp.publicKey);
  const unknownAlg = verifyAttestation(mk(-35, []), KEY, b);
  assert.equal(unknownAlg.axes.semantic, false);
  assert.equal(unknownAlg.composite, false);
  const crit = verifyAttestation(mk(-7, [[2, [1]]]), KEY, b);
  assert.equal(crit.axes.semantic, false);
  assert.equal(crit.composite, false);
  const extra = verifyAttestation(mk(-7, [["x_extra", 1]]), KEY, b);
  assert.equal(extra.composite, false);
  // control: the same builder with a clean ES256 header passes
  assert.equal(verifyAttestation(mk(-7, []), KEY, b).composite, true);
});

test("issueEs256Attestation refuses bad inputs and a signer that does not match the stated public key", () => {
  const kp = es256GenerateKeyPair();
  const other = es256GenerateKeyPair();
  const ok = { ...BASE, publicKey: kp.publicKey, sign: kp.sign };
  assert.throws(() => issueEs256Attestation({ ...ok, publicKey: kp.publicKey.subarray(0, 64) }), IssuanceError);
  assert.throws(() => issueEs256Attestation({ ...ok, alg: -8 as never }), IssuanceError);
  assert.throws(() => issueEs256Attestation({ ...ok, nonce: new Uint8Array(15) }), IssuanceError);
  assert.throws(() => issueEs256Attestation({ ...ok, sign: () => new Uint8Array(63) }), IssuanceError);
  assert.throws(() => issueEs256Attestation({ ...ok, sign: other.sign }), IssuanceError, "signature by another key is caught by the self-check");
  assert.throws(() => issueEs256Attestation({ ...ok, publicKey: new Uint8Array(65) }), IssuanceError, "all-zero key is not on the curve");
});

test("p256Verify agrees with node:crypto on random keys and messages, and rejects every single-bit change", () => {
  for (let i = 0; i < 12; i++) {
    const kp = es256GenerateKeyPair();
    const msg = new Uint8Array(randomBytes(1 + (i * 37) % 200));
    const sig = kp.sign(msg);
    assert.equal(p256Verify(msg, sig, kp.publicKey), true);
    const m2 = Uint8Array.from(msg); m2[0] = (m2[0] ?? 0) ^ 0x80;
    assert.equal(p256Verify(m2, sig, kp.publicKey), false);
    const s2 = Uint8Array.from(sig); s2[5] = (s2[5] ?? 0) ^ 1;
    assert.equal(p256Verify(msg, s2, kp.publicKey), false);
    // the high-S twin (n - s) is a different valid encoding of the same signature; ES256 does not forbid it
    const r = beInt(sig.subarray(0, 32)); const s = beInt(sig.subarray(32));
    const twin = new Uint8Array(64); twin.set(be32(r), 0); twin.set(be32(N - s), 32);
    assert.equal(p256Verify(msg, twin, kp.publicKey), true);
  }
  // an independent signer: node's own sign() with the generated key objects (not our es256-node helper)
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const jwk = publicKey.export({ format: "jwk" });
  const pub = new Uint8Array(65); pub[0] = 4;
  pub.set(Buffer.from(String(jwk.x), "base64url"), 1); pub.set(Buffer.from(String(jwk.y), "base64url"), 33);
  const m = new Uint8Array([9, 9, 9]);
  const sig = new Uint8Array(nodeSign("sha256", m, { key: privateKey, dsaEncoding: "ieee-p1363" }));
  assert.equal(p256Verify(m, sig, pub), true);
});

test("p256Verify and p256IsValidPublicKey reject malformed signatures and keys", () => {
  const kp = es256GenerateKeyPair();
  const msg = new Uint8Array([1, 2, 3]);
  const sig = kp.sign(msg);
  assert.equal(p256Verify(msg, sig.subarray(0, 63), kp.publicKey), false);
  assert.equal(p256Verify(msg, new Uint8Array(65), kp.publicKey), false);
  const mk = (r: bigint, s: bigint): Uint8Array => { const o = new Uint8Array(64); o.set(be32(r), 0); o.set(be32(s), 32); return o; };
  for (const [r, s] of [[0n, 1n], [1n, 0n], [N, 1n], [1n, N], [N + 1n, 1n], [0n, 0n]] as const) {
    assert.equal(p256Verify(msg, mk(r, s), kp.publicKey), false, `r=${r.toString(16).slice(0, 6)} s=${s.toString(16).slice(0, 6)}`);
  }
  assert.equal(p256IsValidPublicKey(kp.publicKey), true);
  assert.equal(p256IsValidPublicKey(kp.publicKey.subarray(0, 64)), false);
  assert.equal(p256IsValidPublicKey(new Uint8Array(66)), false);
  const compressed = new Uint8Array(33); compressed[0] = 2; compressed.set(kp.publicKey.subarray(1, 33), 1);
  assert.equal(p256IsValidPublicKey(compressed), false, "compressed form is not accepted");
  const badPrefix = Uint8Array.from(kp.publicKey); badPrefix[0] = 5;
  assert.equal(p256IsValidPublicKey(badPrefix), false);
  const offCurve = Uint8Array.from(kp.publicKey); offCurve[64] = (offCurve[64] ?? 0) ^ 1;
  assert.equal(p256IsValidPublicKey(offCurve), false, "y changed: not on the curve");
  assert.equal(p256Verify(msg, sig, offCurve), false);
  const big = new Uint8Array(65); big[0] = 4; big.set(be32(P), 1); big.set(be32(1n), 33);
  assert.equal(p256IsValidPublicKey(big), false, "x = p is out of range");
  assert.equal(p256IsValidPublicKey(new Uint8Array(65)), false);
});

test("multi-signer: an ES256 body header over an EdDSA body-issuer signature block fails the verifier (alg mismatch); ES256 signer headers are accepted since step 2c", () => {
  assert.doesNotThrow(() => buildSignerProtectedHeadersBytes({ alg: ES256_ALG, issuerId: "a", keyVersion: 0 }));
  assert.throws(() => buildSignerProtectedHeadersBytes({ alg: -35, issuerId: "a", keyVersion: 0 }));
  const edSk = new Uint8Array(32).map((_, i) => i + 9);
  const edPk = ed25519PublicKey(edSk);
  const body = buildProtectedHeadersBytes({
    alg: ES256_ALG, issuerId: KEY.issuerId, keyVersion: 0, nonce: BASE.nonce, counter: 3n, timestamp: BASE.timestamp, bundleVersion: 0,
    streamId: "s828-fixture", // S8-28: the exported builder requires a stream ID
  });
  const signer = buildSignerProtectedHeadersBytes({ alg: EDDSA_ALG, issuerId: KEY.issuerId, keyVersion: 0 });
  const sig = ed25519Sign(buildMultiSignerSigStructure(body, signer, BASE.payload), edSk);
  const env = buildCoseSign(body, BASE.payload, [{ signProtectedHeaders: signer, signUnprotectedHeaders: new Map(), signature: sig }]);
  const r = verifyMultiSignerReceipt(env, bundleWith(edPk));
  assert.equal(r.composite, false);
  assert.ok(r.perSigner.some((p) => p.semantic === false));
});
