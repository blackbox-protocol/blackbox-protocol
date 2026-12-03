// SPDX-License-Identifier: Apache-2.0
// ES256 receipts through the downstream verifier paths: strict replay, sequence chain, content and envelope hashes.
// Throwaway test keys only.
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  buildCoseSign1,
  createInMemoryReplayTracker,
  issueEs256Attestation,
  parseCoseSign1,
  receiptContentHash,
  receiptEnvelopeHash,
  serializeKeyId,
  verifyAttestation,
  verifyAttestationSequence,
} from "../src/index.ts";
import type { KeyId, TrustAnchorBundle } from "../src/index.ts";
import { es256GenerateKeyPair } from "../src/es256-node.ts";

const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const KEY: KeyId = { issuerId: "es-paths", keyVersion: 0 };
const nonce = (seed: number): Uint8Array => new Uint8Array(16).map((_, i) => (seed * 11 + i) & 0xff);
const bundleWith = (publicKey: Uint8Array): TrustAnchorBundle => ({
  bundleVersion: 0,
  authorizedIssuers: [KEY],
  publicKeysByKeyId: new Map([[serializeKeyId(KEY), publicKey]]),
  revokedKeyIds: new Set<string>(),
});
const be = (b: Uint8Array): bigint => BigInt("0x" + Buffer.from(b).toString("hex"));
const be32 = (v: bigint): Uint8Array => Uint8Array.from(Buffer.from(v.toString(16).padStart(64, "0"), "hex"));

test("strict replay with a tracker: an ES256 receipt is accepted once and its replay is refused", () => {
  const kp = es256GenerateKeyPair();
  const bytes = issueEs256Attestation({
    issuerId: KEY.issuerId, keyVersion: 0, publicKey: kp.publicKey, sign: kp.sign, nonce: nonce(1), counter: 1n,
    timestamp: "2026-06-01T00:00:00Z", bundleVersion: 0, payload: new Uint8Array([9]), streamId: "stream-a",
  });
  const tracker = createInMemoryReplayTracker();
  const ctx = { replayTracker: tracker, replayMode: "strict" as const };
  const first = verifyAttestation(bytes, KEY, bundleWith(kp.publicKey), ctx);
  assert.equal(first.composite, true, JSON.stringify(first.perAxisErrors));
  assert.equal(first.axes.replay, true);
  const second = verifyAttestation(bytes, KEY, bundleWith(kp.publicKey), ctx);
  assert.equal(second.composite, false);
  assert.equal(second.axes.replay, false);
  assert.ok(second.perAxisErrors.some((e) => e.axis === "replay"));
});

test("sequence chain: two ES256 receipts linked by prev_hash pass; a broken link fails", () => {
  const kp = es256GenerateKeyPair();
  const mk = (counter: bigint, seed: number, prevHash: Uint8Array | null): Uint8Array => issueEs256Attestation({
    issuerId: KEY.issuerId, keyVersion: 0, publicKey: kp.publicKey, sign: kp.sign, nonce: nonce(seed), counter,
    timestamp: "2026-06-01T00:00:0" + String(Number(counter)) + "Z", bundleVersion: 0, payload: new Uint8Array([Number(counter)]),
    streamId: "chain-a", prevHash,
  });
  const r1 = mk(1n, 1, null);
  const r2 = mk(2n, 2, receiptContentHash(r1));
  const b = bundleWith(kp.publicKey);
  const ok = verifyAttestationSequence([r1, r2], KEY, b);
  assert.equal(ok.composite, true, JSON.stringify(ok.chainErrors));
  assert.equal(ok.chain, true);
  const r2bad = mk(2n, 3, new Uint8Array(32).fill(7));
  const bad = verifyAttestationSequence([r1, r2bad], KEY, b);
  assert.equal(bad.composite, false);
  assert.equal(bad.chain, false);
});

test("ES256 signatures are not unique: the high-S twin verifies, shares the content hash, and has a different envelope hash", () => {
  const kp = es256GenerateKeyPair();
  const bytes = issueEs256Attestation({
    issuerId: KEY.issuerId, keyVersion: 0, publicKey: kp.publicKey, sign: kp.sign, nonce: nonce(4), counter: 1n,
    timestamp: "2026-06-01T00:00:00Z", bundleVersion: 0, payload: new Uint8Array([5, 5]), streamId: "twin",
  });
  const env = parseCoseSign1(bytes);
  const r = be(env.signature.subarray(0, 32)); const s = be(env.signature.subarray(32));
  const twinSig = new Uint8Array(64); twinSig.set(be32(r), 0); twinSig.set(be32(N - s), 32);
  const twin = buildCoseSign1(env.protectedHeaders, env.payload, twinSig);
  const b = bundleWith(kp.publicKey);
  assert.equal(verifyAttestation(twin, KEY, b).composite, true, "high-S form is accepted (RFC 9053 does not forbid it)");
  assert.deepEqual(Array.from(receiptContentHash(twin)), Array.from(receiptContentHash(bytes)), "chain linkage ignores the signature bytes");
  assert.notDeepEqual(Array.from(receiptEnvelopeHash(twin)), Array.from(receiptEnvelopeHash(bytes)), "envelope hash is artifact identity, not replay identity");
  // replay identity is (scope, nonce, counter): the twin of an accepted receipt is refused as a replay
  const tracker = createInMemoryReplayTracker();
  const ctx = { replayTracker: tracker, replayMode: "strict" as const };
  assert.equal(verifyAttestation(bytes, KEY, b, ctx).composite, true);
  assert.equal(verifyAttestation(twin, KEY, b, ctx).composite, false, "the twin cannot be replayed past the tracker");
});

test("the content hash commits to the algorithm: the same content under -7 and -9 hashes differently", () => {
  const kp = es256GenerateKeyPair();
  const base = { issuerId: KEY.issuerId, keyVersion: 0, publicKey: kp.publicKey, sign: kp.sign, nonce: nonce(6), counter: 1n,
    timestamp: "2026-06-01T00:00:00Z", bundleVersion: 0, payload: new Uint8Array([1]), streamId: "alg-commit" };
  const a7 = issueEs256Attestation({ ...base, alg: -7 });
  const a9 = issueEs256Attestation({ ...base, alg: -9 });
  assert.notDeepEqual(Array.from(receiptContentHash(a7)), Array.from(receiptContentHash(a9)));
});
