// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  ed25519PublicKey,
  receiptContentHash,
  receiptEnvelopeHash,
} from "../src/index.ts";

import { issueAttestation } from "../src/index.ts";
// LEGACY BYTES on purpose: the "legacy receipt (no streamId) still hashes" case uses the internal legacy entry (listed in
// packages/core/LEGACY-ISSUANCE-CALLERS.md); every input with a stream ID goes through public issuance.
import { issueAttestation as issueLegacyAttestation } from "../src/legacy-issuance.ts";
import type { IssuanceInput } from "../src/legacy-issuance.ts";

function makeSecretKey(seed: number): Uint8Array {
  const k = new Uint8Array(32);
  for (let i = 0; i < 32; i++) k[i] = (seed + i) & 0xff;
  return k;
}

function makeNonce(seed: number): Uint8Array {
  const n = new Uint8Array(16);
  for (let i = 0; i < 16; i++) n[i] = (seed * 7 + i) & 0xff;
  return n;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function issue(opts: Partial<IssuanceInput> & { streamId?: string }): Uint8Array {
  const secretKey = makeSecretKey(opts.counter !== undefined ? Number(opts.counter) : 1);
  const publicKey = ed25519PublicKey(secretKey);
  const input: IssuanceInput = {
    issuerId: opts.issuerId ?? "issuer-a",
    keyVersion: opts.keyVersion ?? 0,
    secretKey,
    publicKey,
    nonce: opts.nonce ?? makeNonce(1),
    counter: opts.counter ?? 0n,
    timestamp: opts.timestamp ?? "2026-06-01T00:00:00Z",
    bundleVersion: opts.bundleVersion ?? 0,
    payload: opts.payload ?? new Uint8Array([1, 2, 3, 4]),
    streamId: opts.streamId,
    receiptKind: opts.receiptKind,
  };
  return input.streamId === undefined ? issueLegacyAttestation(input) : issueAttestation({ ...input, streamId: input.streamId });
}

test("receiptContentHash is deterministic for same envelope", () => {
  const env = issue({ streamId: "s1" });
  const a = receiptContentHash(env);
  const b = receiptContentHash(env);
  assert.equal(a.length, 32);
  assert.ok(bytesEqual(a, b), "same envelope must produce identical content hash");
});

test("receiptEnvelopeHash is deterministic for same envelope", () => {
  const env = issue({ streamId: "s1" });
  const a = receiptEnvelopeHash(env);
  const b = receiptEnvelopeHash(env);
  assert.equal(a.length, 32);
  assert.ok(bytesEqual(a, b));
});

test("receiptContentHash differs from receiptEnvelopeHash for signed envelopes", () => {
  const env = issue({ streamId: "s1" });
  const c = receiptContentHash(env);
  const e = receiptEnvelopeHash(env);
  assert.ok(!bytesEqual(c, e), "content hash and envelope hash must differ");
});

test("receiptContentHash: absent prev_hash and null prev_hash normalize identically", () => {
  const env = issue({ streamId: "s1" });
  const absent = receiptContentHash(env);
  const explicitNull = receiptContentHash(env, { prevHash: null });
  assert.ok(
    bytesEqual(absent, explicitNull),
    "absent prevHash and null prevHash MUST normalize to identical hash",
  );
});

test("receiptContentHash: concrete prev_hash differs from genesis", () => {
  const env = issue({ streamId: "s1" });
  const genesis = receiptContentHash(env);
  const withPrev = receiptContentHash(env, {
    prevHash: new Uint8Array(32).fill(0xaa),
  });
  assert.ok(!bytesEqual(genesis, withPrev));
});

test("receiptContentHash: different stream_id produces different hash", () => {
  const env1 = issue({ streamId: "s1" });
  const env2 = issue({ streamId: "s2" });
  const h1 = receiptContentHash(env1);
  const h2 = receiptContentHash(env2);
  assert.ok(!bytesEqual(h1, h2));
});

test("receiptContentHash: different nonce produces different hash", () => {
  const env1 = issue({ streamId: "s1", nonce: makeNonce(1) });
  const env2 = issue({ streamId: "s1", nonce: makeNonce(2) });
  assert.ok(!bytesEqual(receiptContentHash(env1), receiptContentHash(env2)));
});

test("receiptContentHash: legacy receipt (no streamId) still hashes", () => {
  const env = issue({}); // legacy: no streamId
  const h = receiptContentHash(env);
  assert.equal(h.length, 32);
});

test("receiptEnvelopeHash: different signing seed produces different envelope hash", () => {
  // Two envelopes signed with different secret keys produce different signatures
  // → receiptEnvelopeHash must differ. (Demonstrates that receiptEnvelopeHash
  // is NOT cosign-stable; this is why receiptContentHash exists for chain.)
  const e1 = issue({ streamId: "s1", counter: 1n });
  const e2 = issue({ streamId: "s1", counter: 2n });
  assert.ok(!bytesEqual(receiptEnvelopeHash(e1), receiptEnvelopeHash(e2)));
});
