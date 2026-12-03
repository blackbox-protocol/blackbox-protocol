// SPDX-License-Identifier: Apache-2.0
// Direct tests added for ULTRA-1 Phase 2 (item 29): ES256 key and signature bounds, and the error that names the public key.
import assert from "node:assert/strict";
import { test } from "node:test";

import { IssuanceError, p256IsValidPublicKey, p256Verify } from "../src/index.ts";
import { es256GenerateKeyPair } from "../src/es256-node.ts";
// S8-28 step 5: the internal legacy entry (stream ID optional); listed in packages/core/LEGACY-ISSUANCE-CALLERS.md
import { issueEs256Attestation } from "../src/index.ts";

const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
function powmod(b: bigint, e: bigint, m: bigint): bigint { let r = 1n; b %= m; while (e > 0n) { if ((e & 1n) === 1n) r = (r * b) % m; b = (b * b) % m; e >>= 1n; } return r; }
function be32(v: bigint): Uint8Array { const o = new Uint8Array(32); for (let i = 31; i >= 0; i--) { o[i] = Number(v & 0xffn); v >>= 8n; } return o; }
function point(x: bigint, y: bigint): Uint8Array { const k = new Uint8Array(65); k[0] = 4; k.set(be32(x), 1); k.set(be32(y), 33); return k; }

test("U-I29-1 a public key whose x coordinate is the field prime itself (the same point as x = 0, written non-canonically) is refused; the canonical form of that point is a valid curve point", () => {
  // P-256 has points with x = 0 (b is a square mod p); P mod 4 = 3, so y = b^((p+1)/4) mod p.
  const y = powmod(B, (P + 1n) / 4n, P);
  assert.equal((y * y) % P, B, "the point (0, y) is on the curve");
  assert.equal(p256IsValidPublicKey(point(0n, y)), true, "canonical encoding of (0, y)");
  assert.equal(p256IsValidPublicKey(point(P, y)), false, "x = p is the same residue but not a canonical coordinate");
  assert.equal(p256IsValidPublicKey(point(P + 1n, 0n)), false);
  assert.equal(p256IsValidPublicKey(point(1n, 1n)), false, "off-curve point");
  const k = point(0n, y); k[0] = 5;
  assert.equal(p256IsValidPublicKey(k), false, "prefix other than 0x04");
});

test("U-I29-2 p256Verify refuses a signature with r or s equal to 0 or to the group order, and accepts the untouched signature", () => {
  const kp = es256GenerateKeyPair();
  const msg = new TextEncoder().encode("u29");
  const sig = kp.sign(msg);
  assert.equal(p256Verify(msg, sig, kp.publicKey), true);
  const withRS = (r: bigint, s: bigint): Uint8Array => { const o = new Uint8Array(64); o.set(be32(r), 0); o.set(be32(s), 32); return o; };
  const r0 = BigInt("0x" + Buffer.from(sig.subarray(0, 32)).toString("hex")), s0 = BigInt("0x" + Buffer.from(sig.subarray(32)).toString("hex"));
  for (const bad of [withRS(0n, s0), withRS(r0, 0n), withRS(N, s0), withRS(r0, N), withRS(0n, 0n), withRS(N + 1n, s0)]) assert.equal(p256Verify(msg, bad, kp.publicKey), false);
  assert.equal(p256Verify(msg, withRS(r0, N - s0), kp.publicKey), true, "the high-S twin is accepted (documented)");
});

test("U-I29-3 issueEs256Attestation names the public key when it is not a valid P-256 point (not only a failed signature check)", () => {
  const kp = es256GenerateKeyPair();
  const offCurve = point(1n, 1n);
  const base = { issuerId: "u29", keyVersion: 0, nonce: new Uint8Array(16).fill(2), counter: 1n, timestamp: "2026-06-01T00:00:00Z", bundleVersion: 0, payload: new Uint8Array([0xa0]), streamId: "u-i29" };
  assert.throws(
    () => issueEs256Attestation({ ...base, publicKey: offCurve, sign: kp.sign }),
    (e: unknown) => e instanceof IssuanceError && /publicKey must be a 65-byte uncompressed P-256 point/.test(e.message),
  );
  assert.equal(issueEs256Attestation({ ...base, publicKey: kp.publicKey, sign: kp.sign }).length > 0, true);
});
