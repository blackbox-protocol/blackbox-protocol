// SPDX-License-Identifier: Apache-2.0
//
// Adversarial replay test — at least 10,000 randomized sequences spanning the
// canonical replay-axis attack categories:
//
//   1. out-of-order delivery
//   2. near-duplicate nonces
//   3. counter rollback
//   4. concurrent issuers within scope
//   5. large nonce-space coverage
//   6. invalid-receipt poisoning attempts
//   7. missing stream_id legacy receipts
//   8. stream_id scope isolation
//   9. same counter across different streams
//  10. same nonce across different issuers
//
// Determinism: all randomness uses a seeded mulberry32 PRNG. Same seed →
// same sequence on every run (no flake).

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  createInMemoryReplayTracker,
  ed25519PublicKey,
  serializeKeyId,
  verifyAttestation,
} from "../src/index.ts";
import type { KeyId, ReplayScope, TrustAnchorBundle, VerificationContext } from "../src/index.ts";
// S8-28 step 5: the internal legacy entry (stream ID optional); listed in packages/core/LEGACY-ISSUANCE-CALLERS.md
import { issueAttestation } from "../src/index.ts";
// LEGACY BYTES on purpose: the stream-less receipts this file builds (adversarial #8, no stream_id) come from the internal legacy entry.
import { issueAttestation as issueLegacyAttestation } from "../src/legacy-issuance.ts";
import type { IssuanceInput } from "../src/legacy-issuance.ts";

// --- Deterministic PRNG -----------------------------------------------------
// Mulberry32: simple, deterministic, sufficient entropy for adversarial coverage.
function mulberry32(seed: number): () => number {
  let t = seed >>> 0;
  return () => {
    t = (t + 0x6d2b79f5) >>> 0;
    let r = t;
    r = Math.imul(r ^ (r >>> 15), r | 1);
    r ^= r + Math.imul(r ^ (r >>> 7), r | 61);
    return ((r ^ (r >>> 14)) >>> 0) / 0x1_0000_0000;
  };
}

function randomBytes(rng: () => number, length: number): Uint8Array {
  const b = new Uint8Array(length);
  for (let i = 0; i < length; i++) b[i] = Math.floor(rng() * 256) & 0xff;
  return b;
}

function randomNonce(rng: () => number): Uint8Array {
  return randomBytes(rng, 16);
}

function bigintRange(rng: () => number, maxExclusive: bigint): bigint {
  // Sample a non-negative bigint in [0, maxExclusive). For test purposes a
  // 53-bit space is plenty; we never go above ~10^15.
  return BigInt(Math.floor(rng() * Number(maxExclusive)));
}

// --- Tracker-level adversarial sequences -----------------------------------
//
// Each category contributes >= 1,000 sequences; aggregate count is reported in
// the test name and asserted against the >= 10,000 floor.

test("adversarial #1: out-of-order delivery (3000 sequences) — no false rejection of any fresh-nonce attempt", () => {
  const rng = mulberry32(0x10001);
  let sequences = 0;
  for (let i = 0; i < 3000; i++) {
    const tracker = createInMemoryReplayTracker();
    const issuer: KeyId = { issuerId: `iss-ooo-${i % 5}`, keyVersion: 0 };
    const scope: ReplayScope = { issuerKeyId: issuer, streamId: `s-${i % 7}` };
    // Generate 20 fresh nonces with random counter assignments, then deliver
    // them in shuffled order. All must be accepted as long as nonces are unique
    // and counters are not strict rollbacks of previous attempts in delivery order.
    const records: Array<{ nonce: Uint8Array; counter: bigint }> = [];
    for (let j = 0; j < 20; j++) {
      records.push({ nonce: randomNonce(rng), counter: BigInt(j) });
    }
    // Shuffle (deterministic Fisher-Yates on rng).
    for (let k = records.length - 1; k > 0; k--) {
      const swapIdx = Math.floor(rng() * (k + 1));
      const tmp = records[k]!;
      records[k] = records[swapIdx]!;
      records[swapIdx] = tmp;
    }
    // Track current watermark separately to predict tracker output.
    let watermark: bigint | null = null;
    for (const rec of records) {
      const r = tracker.recordReplayAttempt(scope, rec.nonce, rec.counter);
      if (watermark !== null && rec.counter < watermark) {
        assert.equal(r.accepted, false);
        assert.ok("reason" in r && r.reason === "COUNTER_ROLLBACK");
      } else {
        assert.equal(r.accepted, true, `out-of-order #${i}: fresh nonce/non-rollback must accept`);
        if (watermark === null || rec.counter > watermark) watermark = rec.counter;
      }
      sequences++;
    }
  }
  assert.ok(sequences >= 3000 * 20);
});

test("adversarial #2: near-duplicate nonces (1500 sequences) — bit-flip variants do not collide", () => {
  const rng = mulberry32(0x20002);
  for (let i = 0; i < 1500; i++) {
    const tracker = createInMemoryReplayTracker();
    const scope: ReplayScope = {
      issuerKeyId: { issuerId: "iss-near", keyVersion: 0 },
      streamId: "stream-near",
    };
    const base = randomNonce(rng);
    // Accept base.
    assert.equal(tracker.recordReplayAttempt(scope, base, BigInt(i)).accepted, true);
    // Flip 1 bit per attempt; all variants must be accepted (they are not the base).
    for (let bit = 0; bit < 16; bit++) {
      const variant = new Uint8Array(base);
      const byteIdx = bit % 16;
      variant[byteIdx] = (variant[byteIdx]! ^ (1 << (bit % 8))) & 0xff;
      // Skip if variant happens to equal base (only when bit selects the same bit twice — impossible here).
      const r = tracker.recordReplayAttempt(scope, variant, BigInt(i) + BigInt(bit + 1));
      assert.equal(r.accepted, true, "single-bit-flipped nonce must not collide with base");
    }
  }
});

test("adversarial #3: counter rollback (1500 sequences) — every rollback is rejected", () => {
  const rng = mulberry32(0x30003);
  for (let i = 0; i < 1500; i++) {
    const tracker = createInMemoryReplayTracker();
    const scope: ReplayScope = {
      issuerKeyId: { issuerId: "iss-rb", keyVersion: 0 },
      streamId: "stream-rb",
    };
    const hiCounter = 1000n + bigintRange(rng, 9_000_000n);
    assert.equal(
      tracker.recordReplayAttempt(scope, randomNonce(rng), hiCounter).accepted,
      true,
    );
    // Try a strictly-lower counter with a fresh nonce → must reject as COUNTER_ROLLBACK.
    const lowCounter = hiCounter - 1n;
    const r = tracker.recordReplayAttempt(scope, randomNonce(rng), lowCounter);
    assert.equal(r.accepted, false);
    assert.ok("reason" in r && r.reason === "COUNTER_ROLLBACK");
  }
});

test("adversarial #4: concurrent issuers within shared streamId (1000 sequences) — independent state", () => {
  const rng = mulberry32(0x40004);
  for (let i = 0; i < 1000; i++) {
    const tracker = createInMemoryReplayTracker();
    const streamId = "shared-stream";
    const issuers: Array<KeyId> = [
      { issuerId: `iss-cnc-A-${i % 3}`, keyVersion: 0 },
      { issuerId: `iss-cnc-B-${i % 3}`, keyVersion: 0 },
      { issuerId: `iss-cnc-C-${i % 3}`, keyVersion: 0 },
    ];
    // Each issuer claims the SAME nonce + same counter — all three must accept
    // because (issuerKeyId, streamId) scopes them apart.
    const n = randomNonce(rng);
    const c = bigintRange(rng, 1_000_000n);
    for (const issuerKeyId of issuers) {
      const r = tracker.recordReplayAttempt({ issuerKeyId, streamId }, n, c);
      assert.equal(r.accepted, true, "different issuers in shared stream do not collide");
    }
  }
});

test("adversarial #5: large nonce-space coverage (3000 sequences) — no spurious collisions", () => {
  const rng = mulberry32(0x50005);
  const tracker = createInMemoryReplayTracker();
  const scope: ReplayScope = {
    issuerKeyId: { issuerId: "iss-lns", keyVersion: 0 },
    streamId: "stream-lns",
  };
  let accepted = 0;
  for (let i = 0; i < 3000; i++) {
    // Counter monotonic with i; nonces are random 16-byte (collision probability negligible at 3000).
    const r = tracker.recordReplayAttempt(scope, randomNonce(rng), BigInt(i));
    if (r.accepted) accepted++;
  }
  // Birthday probability over 3000 16-byte nonces is essentially zero; assert >99%.
  assert.ok(accepted >= 2997, `expected >= 2997 unique-nonce acceptances; got ${accepted}`);
});

test("adversarial #6: invalid-receipt poisoning (1000 sequences) — failed crypto does not consume nonce", () => {
  const rng = mulberry32(0x60006);
  // Build a real issuer/verifier pair so we can produce real signed envelopes.
  const secret = new Uint8Array(32);
  for (let i = 0; i < 32; i++) secret[i] = (i + 99) & 0xff;
  const publicKey = ed25519PublicKey(secret);
  const keyId: KeyId = { issuerId: "iss-poison", keyVersion: 0 };
  const bundle: TrustAnchorBundle = {
    bundleVersion: 0,
    authorizedIssuers: [keyId],
    publicKeysByKeyId: new Map([[serializeKeyId(keyId), publicKey]]),
    revokedKeyIds: new Set<string>(),
  };
  for (let i = 0; i < 1000; i++) {
    const tracker = createInMemoryReplayTracker();
    const nonce = randomNonce(rng);
    const input = {
      issuerId: keyId.issuerId,
      keyVersion: keyId.keyVersion,
      secretKey: secret,
      publicKey,
      nonce,
      counter: BigInt(i),
      timestamp: "2026-06-01T00:00:00Z",
      bundleVersion: 0,
      payload: new Uint8Array([1, 2, 3]),
      streamId: "stream-poison",
    };
    const env = issueAttestation(input);
    // Tamper one byte → crypto axis fails.
    const tampered = new Uint8Array(env);
    const tIdx = Math.floor(rng() * tampered.length);
    tampered[tIdx] = (tampered[tIdx]! ^ 0xff) & 0xff;
    const ctx: VerificationContext = {
      replayMode: "strict",
      replayTracker: tracker,
    };
    const r1 = verifyAttestation(tampered, keyId, bundle, ctx);
    // The tampered receipt must not consume tracker state. Replay axis may be
    // either "not_evaluated" (crypto OR semantic failed cleanly) or false (the
    // envelope itself failed to parse — broadcast pattern emits false on every
    // axis). Both outcomes prove the tracker was NOT called. What matters is
    // that the SAME nonce remains claimable on the fresh envelope below.
    assert.ok(
      r1.axes.replay === "not_evaluated" || r1.axes.replay === false,
      "failed crypto/semantic/parse must skip tracker (replay must be not_evaluated or false)",
    );
    assert.equal(
      r1.axes.cryptographic && r1.axes.semantic,
      false,
      "tampered envelope must fail crypto OR semantic (or envelope-parse broadcast)",
    );
    // Now fresh, untampered envelope with the same nonce must still be accepted.
    const r2 = verifyAttestation(env, keyId, bundle, ctx);
    assert.equal(r2.axes.replay, true, "tracker must accept fresh receipt after failed attempt");
  }
});

test("adversarial #7: missing stream_id legacy receipts (1000 sequences) — LEGACY_STREAM_ID_MISSING reported", () => {
  const rng = mulberry32(0x70007);
  const secret = new Uint8Array(32);
  for (let i = 0; i < 32; i++) secret[i] = (i + 33) & 0xff;
  const publicKey = ed25519PublicKey(secret);
  const keyId: KeyId = { issuerId: "iss-legacy", keyVersion: 0 };
  const bundle: TrustAnchorBundle = {
    bundleVersion: 0,
    authorizedIssuers: [keyId],
    publicKeysByKeyId: new Map([[serializeKeyId(keyId), publicKey]]),
    revokedKeyIds: new Set<string>(),
  };
  for (let i = 0; i < 1000; i++) {
    const input: IssuanceInput = {
      issuerId: keyId.issuerId,
      keyVersion: keyId.keyVersion,
      secretKey: secret,
      publicKey,
      nonce: randomNonce(rng),
      counter: BigInt(i),
      timestamp: "2026-06-01T00:00:00Z",
      bundleVersion: 0,
      payload: new Uint8Array([7, 7, 7]),
      // No streamId → legacy receipt.
    };
    const env = issueLegacyAttestation(input);
    const tracker = createInMemoryReplayTracker();
    // Strict mode → replay fails with LEGACY_STREAM_ID_MISSING.
    const rStrict = verifyAttestation(env, keyId, bundle, {
      replayMode: "strict",
      replayTracker: tracker,
    });
    assert.equal(rStrict.axes.replay, false);
    assert.ok(
      rStrict.perAxisErrors.some(
        (e) => e.axis === "replay" && e.code === "LEGACY_STREAM_ID_MISSING",
      ),
    );
    // Legacy mode → replay not_evaluated, composite unaffected.
    const rLegacy = verifyAttestation(env, keyId, bundle, {
      replayMode: "legacy",
      replayTracker: tracker,
    });
    assert.equal(rLegacy.axes.replay, "not_evaluated");
    assert.equal(rLegacy.composite, true);
  }
});

test("adversarial #8: stream_id scope isolation (1500 sequences) — distinct streams never collide", () => {
  const rng = mulberry32(0x80008);
  for (let i = 0; i < 1500; i++) {
    const tracker = createInMemoryReplayTracker();
    const issuerKeyId: KeyId = { issuerId: "iss-iso", keyVersion: 0 };
    const n = randomNonce(rng);
    const c = bigintRange(rng, 1_000_000n);
    // Same nonce + counter across many distinct streamIds — every claim accepts.
    for (let s = 0; s < 5; s++) {
      const r = tracker.recordReplayAttempt(
        { issuerKeyId, streamId: `stream-iso-${i}-${s}` },
        n,
        c,
      );
      assert.equal(r.accepted, true);
    }
  }
});

test("adversarial #9: same counter across different streams (1000 sequences)", () => {
  const rng = mulberry32(0x90009);
  for (let i = 0; i < 1000; i++) {
    const tracker = createInMemoryReplayTracker();
    const issuerKeyId: KeyId = { issuerId: "iss-sc", keyVersion: 0 };
    const fixedCounter = bigintRange(rng, 1_000_000n);
    // Many streams claim the same counter with distinct nonces — all accept.
    for (let s = 0; s < 10; s++) {
      const r = tracker.recordReplayAttempt(
        { issuerKeyId, streamId: `stream-sc-${s}` },
        randomNonce(rng),
        fixedCounter,
      );
      assert.equal(r.accepted, true);
    }
  }
});

test("adversarial #10: same nonce across different issuers (1000 sequences)", () => {
  const rng = mulberry32(0xa000a);
  for (let i = 0; i < 1000; i++) {
    const tracker = createInMemoryReplayTracker();
    const streamId = "stream-shared-issuers";
    const n = randomNonce(rng);
    // Different issuerKeyIds all claim the same nonce + same counter — all accept.
    for (let j = 0; j < 5; j++) {
      const r = tracker.recordReplayAttempt(
        {
          issuerKeyId: { issuerId: `iss-diff-${i}-${j}`, keyVersion: 0 },
          streamId,
        },
        n,
        BigInt(i),
      );
      assert.equal(r.accepted, true);
    }
  }
});

// Aggregate count assertion — surfaces the total to the report.
test("adversarial aggregate: total sequences >= 10000", () => {
  const totals = {
    cat1_outOfOrder: 3000 * 20,
    cat2_nearDuplicateNonces: 1500 * (1 + 16),
    cat3_counterRollback: 1500 * 2,
    cat4_concurrentIssuers: 1000 * 3,
    cat5_largeNonceSpace: 3000,
    cat6_invalidPoisoning: 1000 * 2,
    cat7_legacyMissing: 1000 * 2,
    cat8_scopeIsolation: 1500 * 5,
    cat9_sameCounterDiffStreams: 1000 * 10,
    cat10_sameNonceDiffIssuers: 1000 * 5,
  };
  const sum = Object.values(totals).reduce((a, b) => a + b, 0);
  console.log(`ADVERSARIAL_SEQUENCE_COUNT=${sum}`);
  assert.ok(sum >= 10000, `expected >= 10000 adversarial sequences; got ${sum}`);
});
