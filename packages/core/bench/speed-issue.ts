// SPDX-License-Identifier: Apache-2.0
// The receipt issuers of the speed bench (speed.ts), split out so they can be imported without running the measurement.
// S8-28 step 4 Part C: each issuer puts its receipts in one stream named by a documented constant (never random per call);
// the counter orders the receipts within it.
import { issueAttestation, issueEs256Attestation, ed25519PublicKey } from "../src/index.ts";
import type { KeyId } from "../src/index.ts";
import { es256GenerateKeyPair } from "../src/es256-node.ts";

export const KEY: KeyId = { issuerId: "speed", keyVersion: 0 };
export const BENCH_EDDSA_STREAM_ID = "speed-bench:eddsa";
export const BENCH_ES256_STREAM_ID = "speed-bench:es256";
export const nonce = (i: number): Uint8Array => { const n = new Uint8Array(16); new DataView(n.buffer).setUint32(0, i); return n; };
export const payload = new Uint8Array(256).map((_, i) => i & 255);

/** Throwaway keys (an Ed25519 seed and a fresh P-256 pair) and the two issuers. */
export function makeIssuers(): { edPk: Uint8Array; esPk: Uint8Array; edIssue: (i: number) => Uint8Array; esIssue: (i: number) => Uint8Array } {
  const sk = new Uint8Array(32).map((_, i) => i + 1);
  const edPk = ed25519PublicKey(sk);
  const es = es256GenerateKeyPair();
  const edIssue = (i: number): Uint8Array => issueAttestation({ issuerId: KEY.issuerId, keyVersion: 0, secretKey: sk, publicKey: edPk, nonce: nonce(i),
    counter: BigInt(i), timestamp: "2026-06-01T00:00:00Z", bundleVersion: 0, payload, streamId: BENCH_EDDSA_STREAM_ID });
  const esIssue = (i: number): Uint8Array => issueEs256Attestation({ issuerId: KEY.issuerId, keyVersion: 0, publicKey: es.publicKey, sign: es.sign,
    nonce: nonce(i), counter: BigInt(i), timestamp: "2026-06-01T00:00:00Z", bundleVersion: 0, payload, streamId: BENCH_ES256_STREAM_ID });
  return { edPk, esPk: es.publicKey, edIssue, esIssue };
}
