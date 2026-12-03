// SPDX-License-Identifier: Apache-2.0
// Multi-signer verifier + cosign tests.
//
// Verifies that:
//   - existing COSE_Sign1 receipts continue to verify via verifyAttestation
//   - COSE_Sign envelopes mint via issueMultiSignerAttestation verify via
//     verifyMultiSignerReceipt
//   - cosignAttestation appends signers preserving body bytes and payload
//   - receiptContentHash is signer-list independent (cosign-stable)
//   - receiptEnvelopeHash changes after cosign
//   - tampered signer material / wrong signer key / missing signer fail
//     with exact axis + code attributions
//   - replay and chain behavior is preserved at receipt level
//   - body-issuer-must-sign integrity rule fires on receipts whose body
//     issuer is absent from the signatures array

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  buildCoseSign,
  buildMultiSignerSigStructure,
  buildSignerProtectedHeadersBytes,
  cborEncodeDeterministic,
  createInMemoryReplayTracker,
  ed25519PublicKey,
  ed25519Sign,
  EDDSA_ALG,
  parseCoseSign,
  receiptContentHash,
  receiptEnvelopeHash,
  serializeKeyId,
  verifyAttestation,
  verifyMultiSignerReceipt,
} from "../src/index.ts";
import type { CoseSignatureBlock, CosignerInput, KeyId, TrustAnchorBundle, VerificationContext } from "../src/index.ts";
import { cosignAttestation, issueAttestation, issueMultiSignerAttestation } from "../src/index.ts";
import type { IssuanceInput, MultiSignerIssuanceInput } from "../src/index.ts";

function makeSecret(seed: number): Uint8Array {
  const k = new Uint8Array(32);
  for (let i = 0; i < 32; i++) k[i] = (seed + i + 1) & 0xff;
  return k;
}

function makeNonce(seed: number): Uint8Array {
  const n = new Uint8Array(16);
  for (let i = 0; i < 16; i++) n[i] = (seed * 13 + i + 7) & 0xff;
  return n;
}

interface KeyMaterial {
  readonly secretKey: Uint8Array;
  readonly publicKey: Uint8Array;
  readonly keyId: KeyId;
}

function makeKey(seed: number, issuerId: string): KeyMaterial {
  const secretKey = makeSecret(seed);
  const publicKey = ed25519PublicKey(secretKey);
  const keyId: KeyId = { issuerId, keyVersion: 0 };
  return { secretKey, publicKey, keyId };
}

function makeBundle(...keys: ReadonlyArray<KeyMaterial>): TrustAnchorBundle {
  const m = new Map<string, Uint8Array>();
  for (const k of keys) m.set(serializeKeyId(k.keyId), k.publicKey);
  return {
    bundleVersion: 0,
    authorizedIssuers: keys.map((k) => k.keyId),
    publicKeysByKeyId: m,
    revokedKeyIds: new Set<string>(),
  };
}

function makeIssuance(
  body: KeyMaterial,
  cosigners: ReadonlyArray<KeyMaterial>,
  overrides: {
    streamId?: string;
    prevHash?: Uint8Array | null | undefined;
    payload?: Uint8Array;
    counter?: bigint;
    nonceSeed?: number;
  } = {},
): MultiSignerIssuanceInput {
  return {
    issuerId: body.keyId.issuerId,
    keyVersion: body.keyId.keyVersion,
    secretKey: body.secretKey,
    publicKey: body.publicKey,
    nonce: makeNonce(overrides.nonceSeed ?? 1),
    counter: overrides.counter ?? 0n,
    timestamp: "2026-06-01T00:00:00Z",
    bundleVersion: 0,
    payload: overrides.payload ?? new Uint8Array([1, 2, 3]),
    streamId: overrides.streamId ?? "ms-default",
    cosigners: cosigners.map((c) => ({
      issuerId: c.keyId.issuerId,
      keyVersion: c.keyId.keyVersion,
      secretKey: c.secretKey,
      publicKey: c.publicKey,
    })),
    prevHash: overrides.prevHash,
  };
}

// ---------------------------------------------------------------------------
// Single-signer COSE_Sign1 backward compatibility
// ---------------------------------------------------------------------------

test("compat: existing COSE_Sign1 receipts still verify via verifyAttestation", () => {
  const body = makeKey(1, "issuer-1");
  const bundle = makeBundle(body);
  const input: IssuanceInput = {
    issuerId: body.keyId.issuerId,
    keyVersion: body.keyId.keyVersion,
    secretKey: body.secretKey,
    publicKey: body.publicKey,
    nonce: makeNonce(10),
    counter: 0n,
    timestamp: "2026-06-01T00:00:00Z",
    bundleVersion: 0,
    payload: new Uint8Array([0xaa]),
    streamId: "ms-compat-1",
  };
  const envelope = issueAttestation(input);
  const result = verifyAttestation(envelope, body.keyId, bundle);
  assert.equal(result.composite, true);
  assert.equal(result.axes.cryptographic, true);
  assert.equal(result.axes.semantic, true);
});

test("compat: verifyMultiSignerReceipt rejects a COSE_Sign1 envelope as parse failure", () => {
  const body = makeKey(2, "issuer-1");
  const bundle = makeBundle(body);
  const envelope = issueAttestation({
    issuerId: body.keyId.issuerId,
    keyVersion: body.keyId.keyVersion,
    secretKey: body.secretKey,
    publicKey: body.publicKey,
    nonce: makeNonce(11),
    counter: 0n,
    timestamp: "2026-06-01T00:00:00Z",
    bundleVersion: 0,
    payload: new Uint8Array([0xaa]),
    streamId: "ms-compat-2",
  });
  const result = verifyMultiSignerReceipt(envelope, bundle);
  assert.equal(result.composite, false);
  // Envelope parse failure broadcasts ENVELOPE_PARSE_FAILED to every axis.
  const parseErrs = result.receiptPerAxisErrors.filter(
    (e) => e.code === "ENVELOPE_PARSE_FAILED",
  );
  assert.equal(parseErrs.length, 7);
});

// ---------------------------------------------------------------------------
// Multi-signer happy path
// ---------------------------------------------------------------------------

test("multi-signer: well-formed receipt with 1 signer (body issuer only) verifies", () => {
  const body = makeKey(3, "issuer-1");
  const bundle = makeBundle(body);
  const envelope = issueMultiSignerAttestation(makeIssuance(body, []));
  const r = verifyMultiSignerReceipt(envelope, bundle);
  assert.equal(r.composite, true);
  assert.equal(r.perSigner.length, 1);
  assert.equal(r.perSigner[0]!.cryptographic, true);
  assert.equal(r.perSigner[0]!.semantic, true);
  assert.equal(r.authorization, true);
  assert.equal(r.temporal, true);
  assert.equal(r.revocation, true);
  assert.equal(r.replay, "not_evaluated");
  assert.equal(r.chain, "not_evaluated");
});

test("multi-signer: well-formed receipt with body issuer + 2 cosigners verifies", () => {
  const body = makeKey(4, "issuer-1");
  const co1 = makeKey(5, "cosigner-A");
  const co2 = makeKey(6, "cosigner-B");
  const bundle = makeBundle(body, co1, co2);
  const envelope = issueMultiSignerAttestation(makeIssuance(body, [co1, co2]));
  const r = verifyMultiSignerReceipt(envelope, bundle);
  assert.equal(r.composite, true);
  assert.equal(r.perSigner.length, 3);
  for (const p of r.perSigner) {
    assert.equal(p.cryptographic, true);
    assert.equal(p.semantic, true);
  }
});

// ---------------------------------------------------------------------------
// Cosign-after-creation behavior
// ---------------------------------------------------------------------------

test("cosign: appended signer verifies; existing signers preserved", () => {
  const body = makeKey(7, "issuer-1");
  const co = makeKey(8, "cosigner-A");
  const bundle = makeBundle(body, co);
  const envelope = issueMultiSignerAttestation(makeIssuance(body, []));
  const cosigned = cosignAttestation(envelope, {
    issuerId: co.keyId.issuerId,
    keyVersion: co.keyId.keyVersion,
    secretKey: co.secretKey,
    publicKey: co.publicKey,
  });
  const r = verifyMultiSignerReceipt(cosigned, bundle);
  assert.equal(r.composite, true);
  assert.equal(r.perSigner.length, 2);
});

test("cosign: does NOT change receiptContentHash (signer-list independence)", () => {
  const body = makeKey(9, "issuer-1");
  const co = makeKey(10, "cosigner-A");
  const envelope = issueMultiSignerAttestation(makeIssuance(body, []));
  const h1 = receiptContentHash(envelope);
  const cosigned = cosignAttestation(envelope, {
    issuerId: co.keyId.issuerId,
    keyVersion: co.keyId.keyVersion,
    secretKey: co.secretKey,
    publicKey: co.publicKey,
  });
  const h2 = receiptContentHash(cosigned);
  assert.equal(h1.length, 32);
  assert.equal(h2.length, 32);
  for (let i = 0; i < 32; i++) {
    assert.equal(h1[i], h2[i], `byte ${String(i)} differs`);
  }
});

test("cosign: changes receiptEnvelopeHash (envelope identity changes)", () => {
  const body = makeKey(11, "issuer-1");
  const co = makeKey(12, "cosigner-A");
  const envelope = issueMultiSignerAttestation(makeIssuance(body, []));
  const e1 = receiptEnvelopeHash(envelope);
  const cosigned = cosignAttestation(envelope, {
    issuerId: co.keyId.issuerId,
    keyVersion: co.keyId.keyVersion,
    secretKey: co.secretKey,
    publicKey: co.publicKey,
  });
  const e2 = receiptEnvelopeHash(cosigned);
  let differs = false;
  for (let i = 0; i < 32; i++) if (e1[i] !== e2[i]) differs = true;
  assert.equal(differs, true, "receiptEnvelopeHash must change after cosign");
});

test("cosign: preserves stream_id, prev_hash, payload bytes", () => {
  const body = makeKey(13, "issuer-1");
  const co = makeKey(14, "cosigner-A");
  const prevHash = new Uint8Array(32).fill(0x42);
  const payload = new Uint8Array([0xaa, 0xbb, 0xcc, 0xdd]);
  const envelope = issueMultiSignerAttestation(
    makeIssuance(body, [], { streamId: "stream-x", prevHash, payload }),
  );
  const cosigned = cosignAttestation(envelope, {
    issuerId: co.keyId.issuerId,
    keyVersion: co.keyId.keyVersion,
    secretKey: co.secretKey,
    publicKey: co.publicKey,
  });
  const parsedBefore = parseCoseSign(envelope);
  const parsedAfter = parseCoseSign(cosigned);
  // body_protected bytes byte-identical
  assert.equal(
    parsedBefore.bodyProtectedHeaders.length,
    parsedAfter.bodyProtectedHeaders.length,
  );
  for (let i = 0; i < parsedBefore.bodyProtectedHeaders.length; i++) {
    assert.equal(parsedBefore.bodyProtectedHeaders[i], parsedAfter.bodyProtectedHeaders[i]);
  }
  // payload byte-identical
  assert.equal(parsedBefore.payload.length, parsedAfter.payload.length);
  for (let i = 0; i < parsedBefore.payload.length; i++) {
    assert.equal(parsedBefore.payload[i], parsedAfter.payload[i]);
  }
});

test("cosign: preserves chain verification", () => {
  const body = makeKey(15, "issuer-1");
  const co = makeKey(16, "cosigner-A");
  const bundle = makeBundle(body, co);
  // Genesis-shaped receipt: prev_hash undefined.
  const envelope = issueMultiSignerAttestation(
    makeIssuance(body, [], { streamId: "stream-1" }),
  );
  // Chain "genesis" mode: receipt is genesis-shaped → chain pass.
  const r1 = verifyMultiSignerReceipt(envelope, bundle, { chainMode: "genesis" });
  assert.equal(r1.chain, true);
  // After cosign, chain still passes (body_protected unchanged).
  const cosigned = cosignAttestation(envelope, {
    issuerId: co.keyId.issuerId,
    keyVersion: co.keyId.keyVersion,
    secretKey: co.secretKey,
    publicKey: co.publicKey,
  });
  const r2 = verifyMultiSignerReceipt(cosigned, bundle, { chainMode: "genesis" });
  assert.equal(r2.chain, true);
});

// ---------------------------------------------------------------------------
// Tampering, missing, wrong-key
// ---------------------------------------------------------------------------

test("tamper: bit-flip in a signature → that signer cryptographic fails", () => {
  const body = makeKey(17, "issuer-1");
  const co = makeKey(18, "cosigner-A");
  const bundle = makeBundle(body, co);
  const envelope = issueMultiSignerAttestation(makeIssuance(body, [co]));
  // Parse, flip last byte of signatures[1].signature, rebuild envelope.
  const parsed = parseCoseSign(envelope);
  const flipped = new Uint8Array(parsed.signatures[1]!.signature);
  flipped[flipped.length - 1] = (flipped[flipped.length - 1] as number) ^ 0xff;
  const newBlocks: ReadonlyArray<CoseSignatureBlock> = [
    parsed.signatures[0]!,
    {
      signProtectedHeaders: parsed.signatures[1]!.signProtectedHeaders,
      signUnprotectedHeaders: parsed.signatures[1]!.signUnprotectedHeaders,
      signature: flipped,
    },
  ];
  const tampered = buildCoseSign(parsed.bodyProtectedHeaders, parsed.payload, newBlocks);
  const r = verifyMultiSignerReceipt(tampered, bundle);
  assert.equal(r.composite, false);
  assert.equal(r.perSigner[0]!.cryptographic, true);
  assert.equal(r.perSigner[1]!.cryptographic, false);
  const errs = r.perSigner[1]!.perAxisErrors.filter((e) => e.code === "SIGNATURE_INVALID");
  assert.ok(errs.length >= 1);
});

test("missing key in trust bundle for a signer → PUBLIC_KEY_NOT_RESOLVED for that signer", () => {
  const body = makeKey(19, "issuer-1");
  const co = makeKey(20, "cosigner-A");
  // Bundle lacks `co` — only body issuer registered.
  const bundle = makeBundle(body);
  const envelope = issueMultiSignerAttestation(makeIssuance(body, [co]));
  const r = verifyMultiSignerReceipt(envelope, bundle);
  assert.equal(r.composite, false);
  assert.equal(r.perSigner[0]!.cryptographic, true);
  assert.equal(r.perSigner[1]!.cryptographic, false);
  const errs = r.perSigner[1]!.perAxisErrors.filter((e) => e.code === "PUBLIC_KEY_NOT_RESOLVED");
  assert.ok(errs.length >= 1);
});

test("wrong signer key: signer says they're 'cosigner-A' but bundle binds a different pubkey to that id → SIGNATURE_INVALID", () => {
  const body = makeKey(21, "issuer-1");
  const realCo = makeKey(22, "cosigner-A");
  const wrongCo = makeKey(23, "cosigner-A"); // same id, different key
  // Bundle has wrongCo's pubkey bound to "cosigner-A:0".
  const m = new Map<string, Uint8Array>();
  m.set(serializeKeyId(body.keyId), body.publicKey);
  m.set(serializeKeyId(realCo.keyId), wrongCo.publicKey);
  const bundle: TrustAnchorBundle = {
    bundleVersion: 0,
    authorizedIssuers: [body.keyId, realCo.keyId],
    publicKeysByKeyId: m,
    revokedKeyIds: new Set<string>(),
  };
  // Envelope is signed by realCo's secret key.
  const envelope = issueMultiSignerAttestation(makeIssuance(body, [realCo]));
  const r = verifyMultiSignerReceipt(envelope, bundle);
  // realCo's signature is valid for realCo's pubkey, but bundle has wrongCo's
  // pubkey → ed25519Verify fails → SIGNATURE_INVALID.
  assert.equal(r.perSigner[1]!.cryptographic, false);
  const errs = r.perSigner[1]!.perAxisErrors.filter((e) => e.code === "SIGNATURE_INVALID");
  assert.ok(errs.length >= 1);
});

test("missing cosigner: cosignAttestation refuses to duplicate signer keys", () => {
  const body = makeKey(24, "issuer-1");
  const co = makeKey(25, "cosigner-A");
  const envelope = issueMultiSignerAttestation(makeIssuance(body, [co]));
  // Try to cosign with the same co again — duplicate signer key.
  assert.throws(() =>
    cosignAttestation(envelope, {
      issuerId: co.keyId.issuerId,
      keyVersion: co.keyId.keyVersion,
      secretKey: co.secretKey,
      publicKey: co.publicKey,
    }),
  );
});

// ---------------------------------------------------------------------------
// Malformed multi-signer envelope structure
// ---------------------------------------------------------------------------

test("malformed: empty signatures array → envelope parse fails", () => {
  // Build a malformed envelope manually with zero signatures. buildCoseSign
  // refuses, so use a low-level construction.
  const body = makeKey(26, "issuer-1");
  const bodyProtected = (() => {
    const tmp = issueMultiSignerAttestation(makeIssuance(body, []));
    return parseCoseSign(tmp).bodyProtectedHeaders;
  })();
  const payload = new Uint8Array([0xaa]);
  // Manually CBOR-encode [bodyProtected, {}, payload, []] with empty signatures.
  // Using buildCoseSign with empty signatures would throw; use the lower-level
  // CBOR encoder via re-export.
  const malformed = cborEncodeDeterministic([bodyProtected, new Map(), payload, []]);
  const bundle = makeBundle(body);
  const r = verifyMultiSignerReceipt(malformed, bundle);
  assert.equal(r.composite, false);
  assert.ok(
    r.receiptPerAxisErrors.some((e) => e.code === "ENVELOPE_PARSE_FAILED"),
    "expected ENVELOPE_PARSE_FAILED with empty signatures",
  );
});

test("malformed: short signature (not 64 bytes) → envelope parse fails", () => {
  const body = makeKey(27, "issuer-1");
  const env = issueMultiSignerAttestation(makeIssuance(body, []));
  const parsed = parseCoseSign(env);
  // Try to build with a 32-byte signature.
  assert.throws(() => {
    buildCoseSign(parsed.bodyProtectedHeaders, parsed.payload, [
      {
        signProtectedHeaders: parsed.signatures[0]!.signProtectedHeaders,
        signUnprotectedHeaders: parsed.signatures[0]!.signUnprotectedHeaders,
        signature: new Uint8Array(32),
      },
    ]);
  });
});

test("malformed: sign_protected is not a CBOR map → SIGNER_PROTECTED_HEADERS_PARSE_FAILED", () => {
  const body = makeKey(28, "issuer-1");
  const env = issueMultiSignerAttestation(makeIssuance(body, []));
  const parsed = parseCoseSign(env);
  // Replace signatures[0].sign_protected with garbage bytes (still a bytestring,
  // so the envelope parses; but parseSignerProtectedHeaders will fail).
  const garbageSignProtected = new Uint8Array([0xff, 0xff, 0xff]);
  // Re-sign with garbage sign_protected so cryptographic also fails coherently.
  const sigStructure = buildMultiSignerSigStructure(
    parsed.bodyProtectedHeaders,
    garbageSignProtected,
    parsed.payload,
  );
  const newSig = ed25519Sign(sigStructure, body.secretKey);
  const newBlock: CoseSignatureBlock = {
    signProtectedHeaders: garbageSignProtected,
    signUnprotectedHeaders: parsed.signatures[0]!.signUnprotectedHeaders,
    signature: newSig,
  };
  const malformed = buildCoseSign(parsed.bodyProtectedHeaders, parsed.payload, [newBlock]);
  const bundle = makeBundle(body);
  const r = verifyMultiSignerReceipt(malformed, bundle);
  assert.equal(r.composite, false);
  assert.equal(r.perSigner[0]!.semantic, false);
  const errs = r.perSigner[0]!.perAxisErrors.filter(
    (e) => e.code === "SIGNER_PROTECTED_HEADERS_PARSE_FAILED",
  );
  assert.ok(errs.length >= 1);
});

// ---------------------------------------------------------------------------
// Body-issuer-must-sign integrity rule
// ---------------------------------------------------------------------------

test("integrity: body issuer not among signers → BODY_ISSUER_NOT_SIGNED on every per-signer semantic", () => {
  // Construct a malformed envelope where body claims issuer-1 but the sole
  // signer is cosigner-A. We have to do this manually because
  // issueMultiSignerAttestation always self-signs the body issuer.
  const body = makeKey(29, "issuer-1");
  const co = makeKey(30, "cosigner-A");
  const bundle = makeBundle(body, co);
  // Build body_protected naming body issuer.
  const tmp = issueMultiSignerAttestation(makeIssuance(body, []));
  const tmpParsed = parseCoseSign(tmp);
  const bodyProtectedBytes = tmpParsed.bodyProtectedHeaders;
  // Build a sign_protected for cosigner only.
  const coSignProtected = buildSignerProtectedHeadersBytes({
    alg: EDDSA_ALG,
    issuerId: co.keyId.issuerId,
    keyVersion: co.keyId.keyVersion,
  });
  const sigStructure = buildMultiSignerSigStructure(
    bodyProtectedBytes,
    coSignProtected,
    tmpParsed.payload,
  );
  const coSig = ed25519Sign(sigStructure, co.secretKey);
  const malformed = buildCoseSign(bodyProtectedBytes, tmpParsed.payload, [
    {
      signProtectedHeaders: coSignProtected,
      signUnprotectedHeaders: new Map<number | string, unknown>(),
      signature: coSig,
    },
  ]);
  const r = verifyMultiSignerReceipt(malformed, bundle);
  assert.equal(r.composite, false);
  // cosigner's signature itself is valid (cryptographic passes), but body
  // integrity fails (semantic) because body issuer is absent from signer set.
  assert.equal(r.perSigner[0]!.cryptographic, true);
  assert.equal(r.perSigner[0]!.semantic, false);
  const errs = r.perSigner[0]!.perAxisErrors.filter(
    (e) => e.code === "BODY_ISSUER_NOT_SIGNED",
  );
  assert.ok(errs.length >= 1);
});

// ---------------------------------------------------------------------------
// Replay axis preservation at receipt level (multi-signer)
// ---------------------------------------------------------------------------

test("replay: multi-signer receipt with stream_id + tracker → replay passes once, fails on replay", () => {
  const body = makeKey(31, "issuer-1");
  const co = makeKey(32, "cosigner-A");
  const bundle = makeBundle(body, co);
  const tracker = createInMemoryReplayTracker();
  const ctx: VerificationContext = { replayTracker: tracker, replayMode: "strict" };
  const envelope = issueMultiSignerAttestation(
    makeIssuance(body, [co], { streamId: "stream-1" }),
  );
  const r1 = verifyMultiSignerReceipt(envelope, bundle, ctx);
  assert.equal(r1.composite, true);
  assert.equal(r1.replay, true);
  // Second verification with the same tracker → replay fails.
  const r2 = verifyMultiSignerReceipt(envelope, bundle, ctx);
  assert.equal(r2.replay, false);
  assert.equal(r2.composite, false);
});

test("replay: tracker NOT mutated when a per-signer crypto/semantic gate fails", () => {
  const body = makeKey(33, "issuer-1");
  const bundle = makeBundle(body);
  const tracker = createInMemoryReplayTracker();
  const ctx: VerificationContext = { replayTracker: tracker, replayMode: "strict" };

  // Bad envelope: flip a signature byte so cryptographic fails.
  const goodEnv = issueMultiSignerAttestation(
    makeIssuance(body, [], { streamId: "stream-1" }),
  );
  const parsed = parseCoseSign(goodEnv);
  const flipped = new Uint8Array(parsed.signatures[0]!.signature);
  flipped[0] = (flipped[0] as number) ^ 0xff;
  const tampered = buildCoseSign(parsed.bodyProtectedHeaders, parsed.payload, [
    {
      signProtectedHeaders: parsed.signatures[0]!.signProtectedHeaders,
      signUnprotectedHeaders: parsed.signatures[0]!.signUnprotectedHeaders,
      signature: flipped,
    },
  ]);
  const rBad = verifyMultiSignerReceipt(tampered, bundle, ctx);
  assert.equal(rBad.composite, false);
  // replay axis returns "not_evaluated" because per-signer crypto failed.
  assert.equal(rBad.replay, "not_evaluated");
  // The tracker should NOT have consumed the nonce/counter — the same good
  // envelope (with same nonce/counter/stream) should still be accepted.
  const rGood = verifyMultiSignerReceipt(goodEnv, bundle, ctx);
  assert.equal(rGood.replay, true, "tracker must not be poisoned by invalid receipts");
});

// ---------------------------------------------------------------------------
// Chain axis preservation at receipt level (multi-signer)
// ---------------------------------------------------------------------------

test("chain: strict mode with trustedPrevChainHeadHash matching prev_hash → chain passes", () => {
  const body = makeKey(34, "issuer-1");
  const bundle = makeBundle(body);
  const prev = new Uint8Array(32).fill(0xab);
  const envelope = issueMultiSignerAttestation(
    makeIssuance(body, [], { streamId: "s1", prevHash: prev }),
  );
  const r = verifyMultiSignerReceipt(envelope, bundle, {
    chainMode: "strict",
    trustedPrevChainHeadHash: prev,
  });
  assert.equal(r.chain, true);
});

test("chain: strict mode with wrong trustedPrevChainHeadHash → PREV_HASH_MISMATCH", () => {
  const body = makeKey(35, "issuer-1");
  const bundle = makeBundle(body);
  const prev = new Uint8Array(32).fill(0xab);
  const wrong = new Uint8Array(32).fill(0xcd);
  const envelope = issueMultiSignerAttestation(
    makeIssuance(body, [], { streamId: "s1", prevHash: prev }),
  );
  const r = verifyMultiSignerReceipt(envelope, bundle, {
    chainMode: "strict",
    trustedPrevChainHeadHash: wrong,
  });
  assert.equal(r.chain, false);
  assert.ok(r.receiptPerAxisErrors.some((e) => e.code === "PREV_HASH_MISMATCH"));
});

test("chain: genesis mode + receipt with concrete prev_hash → ORPHAN_RECEIPT", () => {
  const body = makeKey(36, "issuer-1");
  const bundle = makeBundle(body);
  const prev = new Uint8Array(32).fill(0xab);
  const envelope = issueMultiSignerAttestation(
    makeIssuance(body, [], { streamId: "s1", prevHash: prev }),
  );
  const r = verifyMultiSignerReceipt(envelope, bundle, { chainMode: "genesis" });
  assert.equal(r.chain, false);
  assert.ok(r.receiptPerAxisErrors.some((e) => e.code === "ORPHAN_RECEIPT"));
});

// ---------------------------------------------------------------------------
// Authorization, temporal, revocation at receipt level
// ---------------------------------------------------------------------------

test("authorization: bundle missing body issuer → ISSUER_NOT_AUTHORIZED", () => {
  const body = makeKey(37, "issuer-1");
  const other = makeKey(38, "other");
  // Bundle has body issuer's pubkey but not in authorizedIssuers and not in
  // publicKeysByKeyId — verifier should fail.
  const bundle: TrustAnchorBundle = {
    bundleVersion: 0,
    authorizedIssuers: [other.keyId],
    publicKeysByKeyId: new Map([[serializeKeyId(other.keyId), other.publicKey]]),
    revokedKeyIds: new Set<string>(),
  };
  const envelope = issueMultiSignerAttestation(makeIssuance(body, []));
  const r = verifyMultiSignerReceipt(envelope, bundle);
  assert.equal(r.authorization, false);
  assert.ok(r.receiptPerAxisErrors.some((e) => e.code === "ISSUER_NOT_AUTHORIZED"));
});

test("revocation: body issuer key revoked → KEY_REVOKED", () => {
  const body = makeKey(39, "issuer-1");
  const bundle: TrustAnchorBundle = {
    bundleVersion: 0,
    authorizedIssuers: [body.keyId],
    publicKeysByKeyId: new Map([[serializeKeyId(body.keyId), body.publicKey]]),
    revokedKeyIds: new Set([serializeKeyId(body.keyId)]),
  };
  const envelope = issueMultiSignerAttestation(makeIssuance(body, []));
  const r = verifyMultiSignerReceipt(envelope, bundle);
  assert.equal(r.revocation, false);
  assert.ok(r.receiptPerAxisErrors.some((e) => e.code === "KEY_REVOKED"));
});

// ---------------------------------------------------------------------------
// N-of-n hardening through n=7
// ---------------------------------------------------------------------------
//
// These tests harden the existing locked n-of-n contract: the substrate
// composite is the logical AND of every per-signer cryptographic+semantic
// verdict plus the receipt-level axes. Threshold (m-of-n) semantics are
// caller-owned per THREAT-MODEL.md "Multi-signer threshold confusion" row
// and KEY-ROTATION-AND-REVOCATION.md "Multi-signer and threshold use", and
// are intentionally NOT a substrate feature. This block exercises:
//
//   - n = 1..7 explicit happy paths;
//   - n = 7 signer-order independence (reversed and shuffled at issuance,
//     and reversed at the encoded-signature level);
//   - n = 7 single-tampered-signer at every position;
//   - decode-path duplicate-signer posture (substrate accepts; uniqueness
//     is caller policy) and duplicate-cannot-rescue-tampered;
//   - issuance-path duplicate-cosigner rejection sanity (carry-forward);
//   - n = 7 unauthorized signer (PUBLIC_KEY_NOT_RESOLVED);
//   - malformed signer identifier (empty issuer_id) fails closed;
//   - n = 7 mixed valid + multiple invalid → composite fails, every
//     invalid position flagged.

function makeNSignerSetup(
  n: number,
  seedBase: number,
  label: string,
): {
  body: KeyMaterial;
  cosigners: KeyMaterial[];
  bundle: TrustAnchorBundle;
} {
  const body = makeKey(seedBase, label + "-issuer");
  const cosigners: KeyMaterial[] = [];
  for (let i = 1; i < n; i++) {
    cosigners.push(makeKey(seedBase + i, label + "-co-" + String(i)));
  }
  const bundle = makeBundle(body, ...cosigners);
  return { body, cosigners, bundle };
}

// n-of-n: explicit happy path for each n in 1..7.
for (let n = 1; n <= 7; n++) {
  test("n-of-n: well-formed receipt with n=" + String(n) + " signers verifies", () => {
    const { body, cosigners, bundle } = makeNSignerSetup(n, 1000 + n * 10, "n" + String(n));
    const envelope = issueMultiSignerAttestation(makeIssuance(body, cosigners));
    const r = verifyMultiSignerReceipt(envelope, bundle);
    assert.equal(r.composite, true);
    assert.equal(r.perSigner.length, n);
    for (let i = 0; i < n; i++) {
      assert.equal(r.perSigner[i]!.cryptographic, true);
      assert.equal(r.perSigner[i]!.semantic, true);
    }
  });
}

// n=7 signer-order independence: reversed cosigner list at issuance.
test("n-of-n: n=7 reversed cosigner list at issuance still verifies", () => {
  const { body, cosigners, bundle } = makeNSignerSetup(7, 2000, "rev");
  const reversed = [...cosigners].reverse();
  const envelope = issueMultiSignerAttestation(makeIssuance(body, reversed));
  const r = verifyMultiSignerReceipt(envelope, bundle);
  assert.equal(r.composite, true);
  assert.equal(r.perSigner.length, 7);
});

// n=7 signer-order independence: deterministic shuffled cosigner list.
test("n-of-n: n=7 deterministic shuffled cosigner list at issuance still verifies", () => {
  const { body, cosigners, bundle } = makeNSignerSetup(7, 2100, "shuf");
  const perm = [2, 0, 4, 1, 5, 3];
  const shuffled = perm.map((i) => cosigners[i]!);
  const envelope = issueMultiSignerAttestation(makeIssuance(body, shuffled));
  const r = verifyMultiSignerReceipt(envelope, bundle);
  assert.equal(r.composite, true);
  assert.equal(r.perSigner.length, 7);
});

// n=7 encoded-signature-order independence: reverse the order of the
// signatures inside the encoded envelope and rebuild. Composite still
// verifies because each signature is bound to (body_protected,
// sign_protected, payload), not to its position.
test("n-of-n: n=7 encoded signature-order reversal preserves composite", () => {
  const { body, cosigners, bundle } = makeNSignerSetup(7, 2200, "enc");
  const envelope = issueMultiSignerAttestation(makeIssuance(body, cosigners));
  const parsed = parseCoseSign(envelope);
  const reversedBlocks: ReadonlyArray<CoseSignatureBlock> = [...parsed.signatures].reverse();
  const rebuilt = buildCoseSign(parsed.bodyProtectedHeaders, parsed.payload, reversedBlocks);
  const r = verifyMultiSignerReceipt(rebuilt, bundle);
  assert.equal(r.composite, true);
  assert.equal(r.perSigner.length, 7);
});

// n=7: single tampered signature at each position i in 0..6. Composite
// fails, only signer i's cryptographic is false, all others pass.
for (let badIdx = 0; badIdx < 7; badIdx++) {
  test(
    "n-of-n: n=7 single tampered signature at index " +
      String(badIdx) +
      " → composite fails",
    () => {
      const { body, cosigners, bundle } = makeNSignerSetup(
        7,
        3000 + badIdx * 10,
        "bad" + String(badIdx),
      );
      const envelope = issueMultiSignerAttestation(makeIssuance(body, cosigners));
      const parsed = parseCoseSign(envelope);
      const newBlocks: ReadonlyArray<CoseSignatureBlock> = parsed.signatures.map((b, i) => {
        if (i !== badIdx) return b;
        const flipped = new Uint8Array(b.signature);
        flipped[0] = (flipped[0] as number) ^ 0xff;
        return {
          signProtectedHeaders: b.signProtectedHeaders,
          signUnprotectedHeaders: b.signUnprotectedHeaders,
          signature: flipped,
        };
      });
      const tampered = buildCoseSign(parsed.bodyProtectedHeaders, parsed.payload, newBlocks);
      const r = verifyMultiSignerReceipt(tampered, bundle);
      assert.equal(r.composite, false);
      assert.equal(r.perSigner.length, 7);
      for (let i = 0; i < 7; i++) {
        assert.equal(
          r.perSigner[i]!.cryptographic,
          i !== badIdx,
          "crypto verdict for signer[" + String(i) + "] (badIdx=" + String(badIdx) + ")",
        );
      }
    },
  );
}

// Decode-path duplicate signer keys: the substrate accepts them. Uniqueness
// is a caller-policy concern per THREAT-MODEL.md "Multi-signer threshold
// confusion" row. This test documents the actual behavior precisely (it is
// NOT a substrate bug under the locked design).
test("n-of-n: decode-path duplicate signer keys accepted by substrate; uniqueness is caller policy", () => {
  const { body, bundle } = makeNSignerSetup(1, 4000, "dup");
  const envelope = issueMultiSignerAttestation(makeIssuance(body, []));
  const parsed = parseCoseSign(envelope);
  // Ed25519 is deterministic → duplicating the existing signature block
  // produces a valid second per-signer verdict with identical signerKeyId.
  const dupBlock: CoseSignatureBlock = {
    signProtectedHeaders: parsed.signatures[0]!.signProtectedHeaders,
    signUnprotectedHeaders: parsed.signatures[0]!.signUnprotectedHeaders,
    signature: parsed.signatures[0]!.signature,
  };
  const withDup = buildCoseSign(parsed.bodyProtectedHeaders, parsed.payload, [
    parsed.signatures[0]!,
    dupBlock,
  ]);
  const r = verifyMultiSignerReceipt(withDup, bundle);
  assert.equal(r.composite, true);
  assert.equal(r.perSigner.length, 2);
  assert.equal(r.perSigner[0]!.cryptographic, true);
  assert.equal(r.perSigner[1]!.cryptographic, true);
  assert.equal(r.perSigner[0]!.signerKeyId.issuerId, r.perSigner[1]!.signerKeyId.issuerId);
  assert.equal(r.perSigner[0]!.signerKeyId.keyVersion, r.perSigner[1]!.signerKeyId.keyVersion);
});

// A duplicate of a valid signer cannot rescue a tampered signer in the same
// envelope: under n-of-n the AND still includes the tampered signer.
test("n-of-n: duplicate of a valid signer cannot rescue a tampered co-signer in the same envelope", () => {
  const { body, cosigners, bundle } = makeNSignerSetup(3, 4100, "rescue");
  const envelope = issueMultiSignerAttestation(makeIssuance(body, cosigners));
  const parsed = parseCoseSign(envelope);
  // Tamper signer[2]'s signature.
  const tamperedSig = new Uint8Array(parsed.signatures[2]!.signature);
  tamperedSig[0] = (tamperedSig[0] as number) ^ 0xff;
  const tamperedBlock: CoseSignatureBlock = {
    signProtectedHeaders: parsed.signatures[2]!.signProtectedHeaders,
    signUnprotectedHeaders: parsed.signatures[2]!.signUnprotectedHeaders,
    signature: tamperedSig,
  };
  // Append a duplicate of signer[1] (valid) to try to rescue the composite.
  const dupBlock = parsed.signatures[1]!;
  const built = buildCoseSign(parsed.bodyProtectedHeaders, parsed.payload, [
    parsed.signatures[0]!,
    parsed.signatures[1]!,
    tamperedBlock,
    dupBlock,
  ]);
  const r = verifyMultiSignerReceipt(built, bundle);
  assert.equal(r.composite, false);
  assert.equal(r.perSigner.length, 4);
  assert.equal(r.perSigner[2]!.cryptographic, false);
});

// Issuance-path duplicate-cosigner rejection in cosignAttestation —
// re-asserted under the duplicate-cannot-inflate-validity bucket so
// any regression in cosignAttestation's duplicate guard trips this test too.
test("n-of-n: cosignAttestation refuses a duplicate cosigner identity (n-of-n carry-forward sanity)", () => {
  const body = makeKey(4200, "issuer-1");
  const co = makeKey(4201, "cosigner-A");
  const envelope = issueMultiSignerAttestation(makeIssuance(body, [co]));
  assert.throws(() =>
    cosignAttestation(envelope, {
      issuerId: co.keyId.issuerId,
      keyVersion: co.keyId.keyVersion,
      secretKey: co.secretKey,
      publicKey: co.publicKey,
    }),
  );
});

// n=7 unauthorized signer: one signer's pubkey is absent from the trust
// anchor bundle. That signer fails cryptographically with
// PUBLIC_KEY_NOT_RESOLVED; composite false.
test("n-of-n: n=7 unauthorized signer at index 5 → PUBLIC_KEY_NOT_RESOLVED; composite fails", () => {
  const body = makeKey(5000, "issuer-unauth");
  const cosigners: KeyMaterial[] = [];
  for (let i = 1; i < 7; i++) {
    cosigners.push(makeKey(5000 + i, "unauth-co-" + String(i)));
  }
  // Bundle omits cosigners[4] — the 6th envelope signer (signatures[5]).
  const authorized = [body, ...cosigners.filter((_, i) => i !== 4)];
  const bundle = makeBundle(...authorized);
  const envelope = issueMultiSignerAttestation(makeIssuance(body, cosigners));
  const r = verifyMultiSignerReceipt(envelope, bundle);
  assert.equal(r.composite, false);
  assert.equal(r.perSigner.length, 7);
  assert.equal(r.perSigner[5]!.cryptographic, false);
  const errs = r.perSigner[5]!.perAxisErrors.filter(
    (e) => e.code === "PUBLIC_KEY_NOT_RESOLVED",
  );
  assert.ok(errs.length >= 1);
});

// Malformed signer identifier: empty issuer_id. The substrate must fail
// closed either at build time (input validation) OR at verify time
// (SIGNER_PROTECTED_HEADERS_INVALID semantic). Either route is acceptable.
test("n-of-n: signer with empty issuer_id fails closed (build-time OR verify-time)", () => {
  const body = makeKey(6000, "issuer-1");
  const bundle = makeBundle(body);
  let emptySignProtected: Uint8Array | null = null;
  let buildSucceeded = false;
  try {
    emptySignProtected = buildSignerProtectedHeadersBytes({
      alg: EDDSA_ALG,
      issuerId: "",
      keyVersion: 0,
    });
    buildSucceeded = true;
  } catch {
    // Build-time rejection — fail-closed at issuance path. Acceptable.
  }
  if (!buildSucceeded) return;
  const tmp = issueMultiSignerAttestation(makeIssuance(body, []));
  const parsed = parseCoseSign(tmp);
  const sigStructure = buildMultiSignerSigStructure(
    parsed.bodyProtectedHeaders,
    emptySignProtected as Uint8Array,
    parsed.payload,
  );
  const sig = ed25519Sign(sigStructure, body.secretKey);
  const malformed = buildCoseSign(parsed.bodyProtectedHeaders, parsed.payload, [
    {
      signProtectedHeaders: emptySignProtected as Uint8Array,
      signUnprotectedHeaders: new Map<number | string, unknown>(),
      signature: sig,
    },
  ]);
  const r = verifyMultiSignerReceipt(malformed, bundle);
  assert.equal(r.composite, false);
  assert.equal(r.perSigner[0]!.semantic, false);
});

// n=7 mixed valid + multiple invalid: indices 0, 3, 6 tampered. Under
// n-of-n the composite must fail and every tampered slot must be flagged.
test("n-of-n: n=7 multiple tampered signatures at indices {0, 3, 6} → composite fails, all three flagged", () => {
  const { body, cosigners, bundle } = makeNSignerSetup(7, 7000, "multi");
  const envelope = issueMultiSignerAttestation(makeIssuance(body, cosigners));
  const parsed = parseCoseSign(envelope);
  const badIndices = [0, 3, 6];
  const newBlocks: ReadonlyArray<CoseSignatureBlock> = parsed.signatures.map((b, i) => {
    if (!badIndices.includes(i)) return b;
    const flipped = new Uint8Array(b.signature);
    flipped[flipped.length - 1] = (flipped[flipped.length - 1] as number) ^ 0xff;
    return {
      signProtectedHeaders: b.signProtectedHeaders,
      signUnprotectedHeaders: b.signUnprotectedHeaders,
      signature: flipped,
    };
  });
  const tampered = buildCoseSign(parsed.bodyProtectedHeaders, parsed.payload, newBlocks);
  const r = verifyMultiSignerReceipt(tampered, bundle);
  assert.equal(r.composite, false);
  assert.equal(r.perSigner.length, 7);
  for (let i = 0; i < 7; i++) {
    assert.equal(
      r.perSigner[i]!.cryptographic,
      !badIndices.includes(i),
      "crypto verdict for signer[" + String(i) + "]",
    );
  }
});
