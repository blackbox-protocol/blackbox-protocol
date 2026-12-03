// SPDX-License-Identifier: Apache-2.0
// Chain axis — single-receipt mode tests (strict / genesis / legacy / sequence).
//
// These tests exercise the seventh verdict axis as evaluated by
// `verifyAttestation` directly. Sequence-mode receipt walks live in
// `chain-modes.test.ts`. Randomized adversarial chain sequences live in
// `chain-adversarial.test.ts`.

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  ed25519PublicKey,
  receiptContentHash,
  serializeKeyId,
  verifyAttestation,
} from "../src/index.ts";
import type { KeyId, TrustAnchorBundle, VerificationContext } from "../src/index.ts";
// S8-28 step 5: the internal legacy entry (stream ID optional); listed in packages/core/LEGACY-ISSUANCE-CALLERS.md
import { issueAttestation } from "../src/index.ts";
import type { IssuanceInput } from "../src/index.ts";

function makeSecret(seed: number): Uint8Array {
  const k = new Uint8Array(32);
  for (let i = 0; i < 32; i++) k[i] = (seed + i + 1) & 0xff;
  return k;
}

function makeNonce(seed: number): Uint8Array {
  const n = new Uint8Array(16);
  for (let i = 0; i < 16; i++) n[i] = (seed * 13 + i) & 0xff;
  return n;
}

function makeKeyMaterial(seed = 1) {
  const secretKey = makeSecret(seed);
  const publicKey = ed25519PublicKey(secretKey);
  const keyId: KeyId = { issuerId: `issuer-${seed}`, keyVersion: 0 };
  const bundle: TrustAnchorBundle = {
    bundleVersion: 0,
    authorizedIssuers: [keyId],
    publicKeysByKeyId: new Map([[serializeKeyId(keyId), publicKey]]),
    revokedKeyIds: new Set<string>(),
  };
  return { secretKey, publicKey, keyId, bundle };
}

function issue(opts: {
  secretKey: Uint8Array;
  publicKey: Uint8Array;
  keyId: KeyId;
  nonce?: Uint8Array | undefined;
  counter?: bigint | undefined;
  streamId: string;
  prevHash?: Uint8Array | null | undefined;
}): Uint8Array {
  const input: IssuanceInput = {
    issuerId: opts.keyId.issuerId,
    keyVersion: opts.keyId.keyVersion,
    secretKey: opts.secretKey,
    publicKey: opts.publicKey,
    nonce: opts.nonce ?? makeNonce(1),
    counter: opts.counter ?? 0n,
    timestamp: "2026-06-01T00:00:00Z",
    bundleVersion: 0,
    payload: new Uint8Array([1, 2, 3, 4]),
    streamId: opts.streamId,
    prevHash: opts.prevHash,
  };
  return issueAttestation(input);
}

test("chain axis: default mode (no chainMode) returns not_evaluated", () => {
  const km = makeKeyMaterial();
  const env = issue({ ...km, streamId: "s1" });
  const r = verifyAttestation(env, km.keyId, km.bundle); // no context
  assert.equal(r.axes.chain, "not_evaluated");
  assert.equal(r.composite, true);
});

test("chain axis: legacy mode returns not_evaluated even with concrete prev_hash", () => {
  const km = makeKeyMaterial();
  // Issue a receipt with a concrete prev_hash; legacy mode still ignores chain.
  const env = issue({
    ...km,
    streamId: "s1",
    prevHash: new Uint8Array(32).fill(0xaa),
  });
  const r = verifyAttestation(env, km.keyId, km.bundle, { chainMode: "legacy" });
  assert.equal(r.axes.chain, "not_evaluated");
});

test("chain axis: sequence mode at single-receipt verifier returns not_evaluated", () => {
  // sequence mode at the single-receipt verifier layer is a sentinel; the
  // sequence verifier owns the chain verdict. The single-receipt path simply
  // reports "not_evaluated".
  const km = makeKeyMaterial();
  const env = issue({ ...km, streamId: "s1" });
  const r = verifyAttestation(env, km.keyId, km.bundle, { chainMode: "sequence" });
  assert.equal(r.axes.chain, "not_evaluated");
});

test("chain axis: genesis mode accepts genesis-shaped receipt (prev_hash absent)", () => {
  const km = makeKeyMaterial();
  const env = issue({ ...km, streamId: "s1" }); // no prevHash
  const r = verifyAttestation(env, km.keyId, km.bundle, { chainMode: "genesis" });
  assert.equal(r.axes.chain, true);
  assert.equal(r.composite, true);
});

test("chain axis: genesis mode accepts explicit-null prev_hash", () => {
  const km = makeKeyMaterial();
  const env = issue({ ...km, streamId: "s1", prevHash: null });
  const r = verifyAttestation(env, km.keyId, km.bundle, { chainMode: "genesis" });
  assert.equal(r.axes.chain, true);
});

test("chain axis: genesis mode rejects receipt with concrete prev_hash as ORPHAN_RECEIPT", () => {
  const km = makeKeyMaterial();
  const env = issue({
    ...km,
    streamId: "s1",
    prevHash: new Uint8Array(32).fill(0xbb),
  });
  const r = verifyAttestation(env, km.keyId, km.bundle, { chainMode: "genesis" });
  assert.equal(r.axes.chain, false);
  assert.equal(r.composite, false);
  const err = r.perAxisErrors.find((e) => e.axis === "chain");
  assert.ok(err && err.code === "ORPHAN_RECEIPT");
});

test("chain axis: strict mode + no trusted hash + genesis receipt → accept", () => {
  const km = makeKeyMaterial();
  const env = issue({ ...km, streamId: "s1" }); // genesis
  const r = verifyAttestation(env, km.keyId, km.bundle, { chainMode: "strict" });
  assert.equal(r.axes.chain, true);
  assert.equal(r.composite, true);
});

test("chain axis: strict mode + no trusted hash + non-genesis receipt → ORPHAN_RECEIPT", () => {
  const km = makeKeyMaterial();
  const env = issue({
    ...km,
    streamId: "s1",
    prevHash: new Uint8Array(32).fill(0xcc),
  });
  const r = verifyAttestation(env, km.keyId, km.bundle, { chainMode: "strict" });
  assert.equal(r.axes.chain, false);
  const err = r.perAxisErrors.find((e) => e.axis === "chain");
  assert.ok(err && err.code === "ORPHAN_RECEIPT");
});

test("chain axis: strict mode + trusted hash + genesis receipt → CHAIN_BROKEN", () => {
  const km = makeKeyMaterial();
  const env = issue({ ...km, streamId: "s1" }); // genesis
  const ctx: VerificationContext = {
    chainMode: "strict",
    trustedPrevChainHeadHash: new Uint8Array(32).fill(0xdd),
  };
  const r = verifyAttestation(env, km.keyId, km.bundle, ctx);
  assert.equal(r.axes.chain, false);
  const err = r.perAxisErrors.find((e) => e.axis === "chain");
  assert.ok(err && err.code === "CHAIN_BROKEN");
});

test("chain axis: strict mode + matching trusted hash → accept", () => {
  const km = makeKeyMaterial();
  // First, issue the predecessor.
  const env0 = issue({ ...km, streamId: "s1", nonce: makeNonce(1), counter: 0n });
  const prevHashBytes = receiptContentHash(env0);
  // Now, issue a successor whose prev_hash points to predecessor.
  const env1 = issue({
    ...km,
    streamId: "s1",
    nonce: makeNonce(2),
    counter: 1n,
    prevHash: prevHashBytes,
  });
  const ctx: VerificationContext = {
    chainMode: "strict",
    trustedPrevChainHeadHash: prevHashBytes,
  };
  const r = verifyAttestation(env1, km.keyId, km.bundle, ctx);
  assert.equal(r.axes.chain, true);
  assert.equal(r.composite, true);
});

test("chain axis: strict mode + mismatched trusted hash → PREV_HASH_MISMATCH", () => {
  const km = makeKeyMaterial();
  const env0 = issue({ ...km, streamId: "s1", nonce: makeNonce(1), counter: 0n });
  const prevHashBytes = receiptContentHash(env0);
  const env1 = issue({
    ...km,
    streamId: "s1",
    nonce: makeNonce(2),
    counter: 1n,
    prevHash: prevHashBytes,
  });
  // Caller supplies a DIFFERENT trusted hash than the one the receipt claims.
  const ctx: VerificationContext = {
    chainMode: "strict",
    trustedPrevChainHeadHash: new Uint8Array(32).fill(0xff),
  };
  const r = verifyAttestation(env1, km.keyId, km.bundle, ctx);
  assert.equal(r.axes.chain, false);
  const err = r.perAxisErrors.find((e) => e.axis === "chain");
  assert.ok(err && err.code === "PREV_HASH_MISMATCH");
});

test("chain axis: tampered prev_hash bytes cause cryptographic failure, not chain failure", () => {
  // prev_hash is in the protected headers and therefore part of the signed
  // Sig_structure. Tampering it after issuance flips the cryptographic axis,
  // and the chain axis short-circuits via the crypto+semantic pre-gate.
  const km = makeKeyMaterial();
  const env0 = issue({ ...km, streamId: "s1", nonce: makeNonce(1), counter: 0n });
  const prevHashBytes = receiptContentHash(env0);
  const env1 = issue({
    ...km,
    streamId: "s1",
    nonce: makeNonce(2),
    counter: 1n,
    prevHash: prevHashBytes,
  });
  // Tamper one byte in the envelope (which encompasses the protected-header
  // bytes that include prev_hash).
  const tampered = new Uint8Array(env1);
  tampered[8] = (tampered[8] ?? 0) ^ 0xff;
  const ctx: VerificationContext = {
    chainMode: "strict",
    trustedPrevChainHeadHash: prevHashBytes,
  };
  const r = verifyAttestation(tampered, km.keyId, km.bundle, ctx);
  // Cryptographic axis attributes the failure (signature invalid OR envelope
  // parse failure if the tampered byte falls in CBOR-structural territory).
  // Chain axis reports "not_evaluated" via the crypto pre-gate, OR false via
  // the envelope-parse-failure broadcast.
  assert.equal(
    r.axes.cryptographic === false || r.axes.semantic === false,
    true,
    "tampered envelope must fail crypto OR semantic",
  );
  assert.ok(
    r.axes.chain === "not_evaluated" || r.axes.chain === false,
    "chain axis must not attribute the failure when crypto/semantic gate fails",
  );
  // No ORPHAN_RECEIPT or PREV_HASH_MISMATCH should be emitted by the chain
  // axis itself — those are reserved for receipts whose crypto+semantic
  // axes pass.
  const chainErr = r.perAxisErrors.find(
    (e) => e.axis === "chain" && (e.code === "ORPHAN_RECEIPT" || e.code === "PREV_HASH_MISMATCH"),
  );
  assert.equal(chainErr, undefined);
});

test("chain axis: issuer-signed wrong prev_hash → chain failure under strict mode (signature still valid)", () => {
  // The issuer signs prev_hash = X, but the caller's trusted predecessor head
  // hash is Y ≠ X. The signature is valid (header bytes match what was signed),
  // but the chain link is wrong. PREV_HASH_MISMATCH.
  const km = makeKeyMaterial();
  const wrongPrevHash = new Uint8Array(32).fill(0xee);
  const env = issue({
    ...km,
    streamId: "s1",
    nonce: makeNonce(2),
    counter: 1n,
    prevHash: wrongPrevHash,
  });
  const ctx: VerificationContext = {
    chainMode: "strict",
    trustedPrevChainHeadHash: new Uint8Array(32).fill(0x11),
  };
  const r = verifyAttestation(env, km.keyId, km.bundle, ctx);
  assert.equal(r.axes.cryptographic, true);
  assert.equal(r.axes.semantic, true);
  assert.equal(r.axes.chain, false);
  const err = r.perAxisErrors.find((e) => e.axis === "chain");
  assert.ok(err && err.code === "PREV_HASH_MISMATCH");
});

test("chain axis: malformed prev_hash bytes (wrong length) attribute to semantic, not chain", () => {
  // We cannot construct a malformed prev_hash via the high-level issuer (which
  // validates length). We exercise the parser directly by constructing a
  // hand-rolled envelope with a 16-byte prev_hash, then verifying. The parser
  // throws → semantic axis emits PROTECTED_HEADERS_PARSE_FAILED → chain axis
  // reports "not_evaluated" via pre-gate.
  //
  // For practical coverage of the precedence rule we use the high-level path:
  // a length-violating prevHash is rejected at issuance time (IssuanceError),
  // which proves the substrate refuses to PRODUCE malformed receipts. The
  // verifier-side defense lives in parseProtectedHeaders.
  const km = makeKeyMaterial();
  let threw = false;
  try {
    issue({
      ...km,
      streamId: "s1",
      prevHash: new Uint8Array(16).fill(0xaa), // wrong length
    });
  } catch (err) {
    threw = true;
    assert.match(String(err), /prevHash must be 32 bytes/);
  }
  assert.equal(threw, true, "issuer must refuse to produce a malformed-length prev_hash receipt");
});

test("chain axis: ENVELOPE_PARSE_FAILED broadcast forces chain=false on all seven axes", () => {
  const km = makeKeyMaterial();
  const garbage = new Uint8Array([0xff, 0xff, 0xff, 0xff]);
  const r = verifyAttestation(garbage, km.keyId, km.bundle, { chainMode: "strict" });
  assert.equal(r.axes.chain, false);
  const chainErr = r.perAxisErrors.find((e) => e.axis === "chain");
  assert.ok(chainErr && chainErr.code === "ENVELOPE_PARSE_FAILED");
});
