// SPDX-License-Identifier: Apache-2.0
// ORDER R-8 Phase 2 (S8-28 issuer repair, PREPARE ONLY): the six negative tests for the core package, each with a positive
// control. Written BEFORE any repair and NOT in the package test script; the unapplied patches add it
// (items/R8-s828-issuer.patch, items/R8-s828-verifier.patch). Synthetic keys only (fixed byte patterns).
//
// Expected results, recorded in logs/R8-negative-tests.txt:
//   HEAD 6f9be03 (unpatched)     One FAIL, Two FAIL, Three FAIL, Four FAIL (boundary rows only), Five pass, Six pass.
//   issuer patch only            One pass (row 11 is a TODO, see below), Two FAIL, Three FAIL (verifier rows), Four FAIL
//                                (boundary rows), Five pass, Six pass.
//   issuer + verifier patches    all pass.
// Five and Six are compatibility guards: they PASS on HEAD by design (legacy history must keep verifying; the sequence verifier
// already emits CHAIN_BROKEN). Four's main rows also pass on HEAD: strict mode with no tracker already REJECTS at
// verifier.ts:651-660 and multi-signer-verifier.ts:497-506; the line-668 not_evaluated path is the NON-strict branch. Only the
// boundary rows (a strict-intending replayMode the verifier does not recognise) fall through, and those are the ones that fail.
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  buildCoseSign, buildCoseSign1, buildMultiSignerSigStructure, buildProtectedHeadersBytes, buildSigStructure, buildSignerProtectedHeadersBytes,
  cborDecode, cborEncodeDeterministic, CoseSign1ParseError, cosignAttestation, cosignAttestationWithSecretKeyCleanup, cosignMixedAttestation, createInMemoryReplayTracker,
  ed25519PublicKey, ed25519Sign, EDDSA_ALG, IssuanceError, issueAttestation, issueAttestationWithSecretKeyCleanup, issueEs256Attestation,
  issueMixedMultiSignerAttestation, issueMultiSignerAttestation, issueMultiSignerAttestationWithSecretKeyCleanup, parseCoseSign,
  parseCoseSign1, parseProtectedHeaders, receiptContentHash, serializeKeyId, verifyAttestation, verifyAttestationSequence,
  verifyMultiSignerReceipt,
} from "../src/index.ts";
import type { CborKey, CborValue, KeyId, TrustAnchorBundle, VerificationContext } from "../src/index.ts";
import { buildProtectedHeadersBytesPermissive, runExternalVerificationContract } from "../src/internal.ts";
import { issueMlDsaAttestation, ML_DSA_44_ALG, ML_DSA_SIZES } from "../src/ml-dsa.ts";
import type { MlDsaIssuanceInput } from "../src/ml-dsa.ts";
import { es256KeyPairFromPrivateScalar } from "../src/es256-node.ts";

// ---- fixtures --------------------------------------------------------------------------------------------------------
// Key pattern and identities are ORDER R-2's (r2-streamid-issuance.test.ts), so the frozen legacy bytes below verify.
const sk = (seed: number): Uint8Array => new Uint8Array(32).map((_, i) => (seed * 37 + i + 11) & 0xff);
const hex = (h: string): Uint8Array => new Uint8Array(Buffer.from(h, "hex"));
const S = sk(71); const P = ed25519PublicKey(S); const C = sk(72); const CP = ed25519PublicKey(C);
const ID: KeyId = { issuerId: "r2-legacy", keyVersion: 0 }; const CID: KeyId = { issuerId: "r2-legacy-co", keyVersion: 0 };
const NOW = "2026-06-01T00:00:00Z";
const bundle = (): TrustAnchorBundle => ({
  bundleVersion: 0, authorizedIssuers: [ID, CID], revokedKeyIds: new Set<string>(),
  publicKeysByKeyId: new Map([[serializeKeyId(ID), P], [serializeKeyId(CID), CP]]),
});

// LEGACY_SIGN1: a legacy-shaped COSE_Sign1 (no stream_id). ORDER R-2 captured it from the issuer at da2ec96 with omitted
// streamId. ORDER R-8 re-minted the SAME inputs with the pre-Slice-8 issuer of this repository's root commit 5ab9c9e (whose
// protected-header schema has no stream_id or prev_hash at all) and got these bytes exactly (logs/R8-slice7-fixtures.txt).
// It is therefore what Slice 7-era code signs. It is NOT a receipt recovered from a Slice 7 deployment: the Slice 7 seal commit
// e5c6fed is not in this repository's object store, and no deployed Slice 7 receipt is committed here (AWAITING-OWNER).
// LEGACY_SIGN1_B: a second fixture from the root-commit issuer (counter 9, different nonce and payload).
// LEGACY_MULTI: legacy-shaped COSE_Sign from R-2's capture; the root-commit code has no multi-signer issuer at all.
const LEGACY_SIGN1 = hex("845873a70127656e6f6e6365507171717171717171717171717171717167636f756e74657207696973737565725f69646972322d6c65676163796974696d657374616d7074323032362d30312d31355430303a30303a30305a6b6b65795f76657273696f6e006e62756e646c655f76657273696f6e00a04d736c696365372d7368617065645840d6b43c587eee2fef373828b9a8f5fc0c4dc40e614058998630123e918ea75fca1d1d284c9f072e95d5d85aa9aa911e3831d7604f5e7abbb1256ac64aa489ff0b");
const LEGACY_SIGN1_B = hex("845873a70127656e6f6e6365507373737373737373737373737373737367636f756e74657209696973737565725f69646972322d6c65676163796974696d657374616d7074323032362d30312d31365430303a30303a30305a6b6b65795f76657273696f6e006e62756e646c655f76657273696f6e00a04f736c696365372d7368617065642d625840a41b0392f6bbcec78ef30626adc118f8c987c0404e8462269b200f83862f462523de85f4dd6440d1b0ef2413f053cb5c800ee1dab9a0e476fa49e76db2193d05");
const LEGACY_MULTI = hex("845873a70127656e6f6e6365507272727272727272727272727272727267636f756e74657208696973737565725f69646972322d6c65676163796974696d657374616d7074323032362d30312d31355430303a30303a30305a6b6b65795f76657273696f6e006e62756e646c655f76657273696f6e00a053736c696365372d7368617065642d6d756c746982835824a30127696973737565725f69646972322d6c65676163796b6b65795f76657273696f6e00a058404e86b722fb4c2648204c45db360c3cbe12f58b607653275fee2756f1bb88042ad736d1c6a3528e16cfde504644e465bfa3f098c7a0335694de2a570018454304835827a30127696973737565725f69646c72322d6c65676163792d636f6b6b65795f76657273696f6e00a05840cfc6ff9af34ed7cf3659eb74dfdc5ab665e5055897d3a94fb70ff23d803f427464a07ed43c5cd816ab306a4371273088a26a4140ae8a85225ced4b2949494a0c");

const base = (counter: bigint, extra: Record<string, unknown> = {}) => ({
  issuerId: ID.issuerId, keyVersion: 0, secretKey: sk(71), publicKey: P, nonce: new Uint8Array(16).fill(Number(counter) & 0xff), counter,
  timestamp: "2026-05-01T00:00:00Z", bundleVersion: 0, payload: new Uint8Array([8, 2, 8]), ...extra,
});
const newSign1 = (counter: bigint, stream = "r8-stream", extra: Record<string, unknown> = {}) =>
  issueAttestation({ ...base(counter), streamId: stream, ...extra } as Parameters<typeof issueAttestation>[0]);
const newMulti = (counter: bigint, stream = "r8-stream") =>
  issueMultiSignerAttestation({ ...base(counter), streamId: stream, cosigners: [{ ...CID, secretKey: sk(72), publicKey: CP }] });
const tracker = () => createInMemoryReplayTracker();
const codes = (errs: ReadonlyArray<{ code: string }>): string[] => errs.map((e) => e.code);

function mintOutcome(mint: () => Uint8Array): string {
  try {
    const r = mint();
    let stream: string;
    try { stream = JSON.stringify(parseProtectedHeaders(parseCoseSign1(r).protectedHeaders).streamId); } catch {
      try { stream = JSON.stringify(parseProtectedHeaders(parseCoseSign(r).bodyProtectedHeaders).streamId); } catch { stream = "UNPARSEABLE"; }
    }
    return `MINTED stream=${stream}`;
  } catch (e) {
    return e instanceof IssuanceError ? "REFUSED" : `THREW ${(e as Error).name}`;
  }
}

// ---- Phase 0 (precondition), observed: stream_id is inside the signed bytes on the VERIFY side --------------------------
// Established by named-file reads (REPORT-R8.md, Phase 0); this is the run-time check of the same fact. Stripping stream_id
// from a signed receipt re-encodes the protected header, the Sig_structure the verifier rebuilds no longer matches, and the
// cryptographic axis fails, so a stripped receipt never reaches the legacy replay path with a valid signature.

function stripStream(protectedBytes: Uint8Array): Uint8Array {
  const m = cborDecode(protectedBytes) as Map<CborKey, CborValue>;
  assert.ok(m.has("stream_id"), "fixture must carry stream_id");
  m.delete("stream_id");
  return cborEncodeDeterministic(m);
}

test("R8 Phase 0: stripping stream_id from a signed COSE_Sign1 or COSE_Sign receipt breaks the signature (cryptographic axis false)", () => {
  const one = parseCoseSign1(newSign1(5n, "r8-phase0"));
  const stripped1 = buildCoseSign1(stripStream(one.protectedHeaders), one.payload, one.signature);
  const v1 = verifyAttestation(stripped1, ID, bundle(), { currentTimestamp: NOW, replayMode: "legacy" });
  assert.deepEqual([v1.axes.cryptographic, v1.composite], [false, false]);
  assert.ok(codes(v1.perAxisErrors).includes("SIGNATURE_INVALID"));
  const multi = parseCoseSign(newMulti(6n, "r8-phase0"));
  const stripped2 = buildCoseSign(stripStream(multi.bodyProtectedHeaders), multi.payload, multi.signatures);
  const v2 = verifyMultiSignerReceipt(stripped2, bundle(), { currentTimestamp: NOW, replayMode: "legacy" });
  assert.equal(v2.composite, false);
  for (const s of v2.perSigner) assert.equal(s.cryptographic, false);
});

test("R8 Phase 0 control: the same receipts, unmodified, pass the cryptographic axis", () => {
  assert.equal(verifyAttestation(newSign1(5n, "r8-phase0"), ID, bundle(), { currentTimestamp: NOW }).axes.cryptographic, true);
  for (const s of verifyMultiSignerReceipt(newMulti(6n, "r8-phase0"), bundle(), { currentTimestamp: NOW }).perSigner) assert.equal(s.cryptographic, true);
});

// ---- One: new issuance omitting stream_id is REFUSED at every core public entrypoint (census rows 1-11) ---------------

const es = () => es256KeyPairFromPrivateScalar(new Uint8Array(32).fill(0x11));
const mlSize = ML_DSA_SIZES.get(ML_DSA_44_ALG) as { publicKey: number; signature: number };
const ROW: ReadonlyArray<readonly [string, (s: Record<string, unknown>) => Uint8Array]> = [
  ["row 1 issueAttestation", (s) => issueAttestation({ ...base(1n), ...s } as Parameters<typeof issueAttestation>[0])],
  ["row 2 issueAttestationWithSecretKeyCleanup", (s) => issueAttestationWithSecretKeyCleanup({ ...base(1n), ...s } as Parameters<typeof issueAttestation>[0])],
  ["row 3 issueEs256Attestation", (s) => { const k = es(); return issueEs256Attestation({
    issuerId: "r8-es", keyVersion: 0, publicKey: k.publicKey, sign: k.sign, nonce: new Uint8Array(16).fill(3), counter: 1n,
    timestamp: "2026-05-01T00:00:00Z", bundleVersion: 0, payload: new Uint8Array([1]), ...s } as Parameters<typeof issueEs256Attestation>[0]); }],
  ["row 4 issueMultiSignerAttestation", (s) => issueMultiSignerAttestation({ ...base(2n), cosigners: [{ ...CID, secretKey: sk(72), publicKey: CP }], ...s } as unknown as Parameters<typeof issueMultiSignerAttestation>[0])],
  ["row 5 issueMultiSignerAttestationWithSecretKeyCleanup", (s) => issueMultiSignerAttestationWithSecretKeyCleanup({ ...base(2n), ...s } as Parameters<typeof issueMultiSignerAttestation>[0])],
  ["row 6 issueMixedMultiSignerAttestation", (s) => issueMixedMultiSignerAttestation({
    signer: { kind: "ed25519", ...ID, secretKey: sk(71), publicKey: P }, nonce: new Uint8Array(16).fill(4), counter: 2n,
    timestamp: "2026-05-01T00:00:00Z", bundleVersion: 0, payload: new Uint8Array([1]), ...s } as Parameters<typeof issueMixedMultiSignerAttestation>[0])],
  ["row 10 issueMlDsaAttestation (stub sign/verify)", (s) => issueMlDsaAttestation({
    issuerId: "r8-pq", keyVersion: 0, alg: ML_DSA_44_ALG, publicKey: new Uint8Array(mlSize.publicKey), sign: () => new Uint8Array(mlSize.signature),
    verify: () => true, nonce: new Uint8Array(16).fill(5), counter: 1n, timestamp: "2026-05-01T00:00:00Z", bundleVersion: 0,
    payload: new Uint8Array([1]), ...s } as unknown as MlDsaIssuanceInput)],
];
const extra = (): { issuerId: string; keyVersion: number; secretKey: Uint8Array; publicKey: Uint8Array } => {
  const k = sk(73); return { issuerId: "r8-extra", keyVersion: 0, secretKey: k, publicKey: ed25519PublicKey(k) };
};
const COSIGN: ReadonlyArray<readonly [string, (body: Uint8Array) => Uint8Array]> = [
  ["row 7 cosignAttestation", (b) => cosignAttestation(b, extra())],
  ["row 8 cosignAttestationWithSecretKeyCleanup", (b) => cosignAttestationWithSecretKeyCleanup(b, extra())],
  ["row 9 cosignMixedAttestation", (b) => cosignMixedAttestation(b, { kind: "ed25519", ...extra() })],
];

test("R8 One (core rows 1-10): every issuance entrypoint REFUSES a new receipt without stream_id, and no cosign re-signs a legacy body", () => {
  const got: Record<string, string> = {};
  for (const [name, mint] of ROW) got[name] = mintOutcome(() => mint({}));
  for (const [name, cos] of COSIGN) got[`${name} on legacy body`] = mintOutcome(() => cos(LEGACY_MULTI));
  const want: Record<string, string> = {};
  for (const k of Object.keys(got)) want[k] = "REFUSED";
  assert.deepEqual(got, want);
});

test("R8 One positive control (core rows 1-10): with an explicit stream_id every entrypoint mints it; cosign on a stream body works", () => {
  for (const [name, mint] of ROW) assert.equal(mintOutcome(() => mint({ streamId: "r8-one" })), 'MINTED stream="r8-one"', name);
  for (const [name, cos] of COSIGN) assert.equal(mintOutcome(() => cos(newMulti(40n, "r8-one"))), 'MINTED stream="r8-one"', name);
});

// Row 11 (raw assembly: buildProtectedHeadersBytes + buildSigStructure + ed25519Sign + buildCoseSign1, all root exports). History:
// a TODO from R-8 Phase 2 (the builder was left permissive, R2-design.md condition 1, AWAITING-OWNER); from S8-28 (a) the exported
// builder refused an absent stream_id, but with CoseSign1ParseError, so this assertion (an issuance refusal) still failed and the
// row stayed a TODO (R8-FIX, 5 Dec). FIXED by rule R8-ROW11-FIX-1 (Owner decision under ruling A1, 10 Dec 2026): the exported builder
// now throws IssuanceError. The todo marker is removed; the assertion below is unchanged.
test("R8 One row 11 [FIXED, R8-ROW11-FIX-1]: raw assembly from root exports can no longer mint a receipt without stream_id", () => {
  const minted = mintOutcome(() => {
    const prot = buildProtectedHeadersBytes({ alg: EDDSA_ALG, issuerId: ID.issuerId, keyVersion: 0, nonce: new Uint8Array(16).fill(6), counter: 6n,
      timestamp: "2026-05-01T00:00:00Z", bundleVersion: 0 });
    const payload = new Uint8Array([6]);
    return buildCoseSign1(prot, payload, ed25519Sign(buildSigStructure(prot, payload), S));
  });
  assert.equal(minted, "REFUSED");
});

// R8-ROW11-FIX-1 negative controls: the fix changes only the class of that one refusal; legacy bytes and verification are unchanged.
const rawHeaders = (counter: bigint, streamId?: string) => ({ alg: EDDSA_ALG, issuerId: ID.issuerId, keyVersion: 0,
  nonce: new Uint8Array(16).fill(Number(counter)), counter, timestamp: "2026-05-01T00:00:00Z", bundleVersion: 0,
  ...(streamId === undefined ? {} : { streamId }) });

test("R8 One row 11 control: the exported builder WITH a stream_id builds a receipt that parses and verifies (strict + tracker)", () => {
  const prot = buildProtectedHeadersBytes(rawHeaders(12n, "r8-row11"));
  assert.equal(parseProtectedHeaders(prot).streamId, "r8-row11");
  const payload = new Uint8Array([12]);
  const r = buildCoseSign1(prot, payload, ed25519Sign(buildSigStructure(prot, payload), S));
  assert.equal(verifyAttestation(r, ID, bundle(), { currentTimestamp: NOW, replayMode: "strict", replayTracker: tracker() }).composite, true);
});

test("R8 One row 11 control: the refusal is an IssuanceError (the package's own class) and returns nothing", () => {
  let out: unknown = "unset"; let err: unknown;
  try { out = buildProtectedHeadersBytes(rawHeaders(13n)); } catch (e) { err = e; }
  assert.equal(out, "unset");
  assert.ok(err instanceof IssuanceError);
  assert.equal((err as Error).name, "IssuanceError");
  assert.match((err as Error).message, /stream_id is required on every new receipt \(S8-28\)/);
});

test("R8 One row 11 control: the internal permissive builder still rebuilds the frozen legacy header byte for byte, and it verifies", () => {
  const prot = parseCoseSign1(LEGACY_SIGN1).protectedHeaders;
  const h = parseProtectedHeaders(prot);
  assert.equal(h.streamId, undefined);
  assert.deepEqual(Buffer.from(buildProtectedHeadersBytesPermissive(h)), Buffer.from(prot));
  const v = verifyAttestation(LEGACY_SIGN1, ID, bundle(), { currentTimestamp: NOW });
  for (const a of ["cryptographic", "semantic", "authorization", "temporal", "revocation"] as const) assert.equal(v.axes[a], true, a);
  assert.equal(v.composite, true);
});

test("R8 One row 11 control: the builder's other refusals keep CoseSign1ParseError (whitespace-only stream_id, short nonce)", () => {
  assert.throws(() => buildProtectedHeadersBytes(rawHeaders(14n, " \t ")), (e: unknown) => e instanceof CoseSign1ParseError && !(e instanceof IssuanceError));
  assert.throws(() => buildProtectedHeadersBytes({ ...rawHeaders(15n, "r8-row11"), nonce: new Uint8Array(8) }), (e: unknown) => e instanceof CoseSign1ParseError);
});

// ---- Two: an explicit replayMode "legacy" must NOT let a stream_id-bearing (new) receipt pass without replay evidence ----

test("R8 Two: explicit replayMode legacy on a receipt that CARRIES stream_id (no tracker) is REJECTED at every public verifier", () => {
  const legacyCtx: VerificationContext = { currentTimestamp: NOW, replayMode: "legacy" };
  const one = verifyAttestation(newSign1(50n), ID, bundle(), legacyCtx);
  const multi = verifyMultiSignerReceipt(newMulti(51n), bundle(), legacyCtx);
  const seq = verifyAttestationSequence([newSign1(52n)], ID, bundle(), { context: legacyCtx });
  assert.deepEqual(
    { sign1: [one.axes.replay, one.composite], multi: [multi.replay, multi.composite], sequence: seq.composite },
    { sign1: [false, false], multi: [false, false], sequence: false },
  );
});

test("R8 Two controls: strict + tracker accepts the same new receipts once; explicit legacy still serves a legacy receipt", () => {
  const strict = (): VerificationContext => ({ currentTimestamp: NOW, replayMode: "strict", replayTracker: tracker() });
  assert.equal(verifyAttestation(newSign1(53n), ID, bundle(), strict()).composite, true);
  assert.equal(verifyMultiSignerReceipt(newMulti(54n), bundle(), strict()).composite, true);
  const legacy = verifyAttestation(LEGACY_SIGN1, ID, bundle(), { currentTimestamp: NOW, replayMode: "legacy" });
  assert.equal(legacy.composite, true);
  assert.equal(legacy.axes.replay, "not_evaluated");
  assert.ok(codes(legacy.perAxisErrors).includes("LEGACY_STREAM_ID_MISSING"));
});

// ---- Three: the "carries a stream_id" predicate at its boundary, issuer side and verifier side -------------------------

const BAD_STREAMS: ReadonlyArray<readonly [string, unknown]> = [
  ["empty string", ""], ["whitespace-only", " \t "], ["null", null], ["wrong type (number 42)", 42], ["wrong type (bytes)", new Uint8Array([1])],
];

test("R8 Three (issuer): empty, whitespace-only, null and wrong-type stream_id are each REFUSED with IssuanceError", () => {
  const got: Record<string, string> = {};
  for (const [name, v] of BAD_STREAMS) got[name] = mintOutcome(() => issueAttestation({ ...base(60n), streamId: v } as unknown as Parameters<typeof issueAttestation>[0]));
  const want: Record<string, string> = {};
  for (const [name] of BAD_STREAMS) want[name] = "REFUSED";
  assert.deepEqual(got, want);
});

function signedWithStreamField(field: { present: false } | { present: true; value: CborValue }, counter: bigint): Uint8Array {
  const m = new Map<CborKey, CborValue>([
    [1, EDDSA_ALG], ["issuer_id", ID.issuerId], ["key_version", 0], ["nonce", new Uint8Array(16).fill(Number(counter))],
    ["counter", counter], ["timestamp", "2026-05-01T00:00:00Z"], ["bundle_version", 0],
  ]);
  if (field.present) m.set("stream_id", field.value);
  const prot = cborEncodeDeterministic(m);
  const payload = new Uint8Array([9]);
  return buildCoseSign1(prot, payload, ed25519Sign(buildSigStructure(prot, payload), S));
}
const VERIFY_CTX: ReadonlyArray<readonly [string, () => VerificationContext | undefined]> = [
  ["strict+tracker", () => ({ currentTimestamp: NOW, replayMode: "strict", replayTracker: tracker() })],
  ["explicit legacy, no tracker", () => ({ currentTimestamp: NOW, replayMode: "legacy" })],
  ["no context (default)", () => undefined],
];

test("R8 Three (verifier): a SIGNED receipt whose stream_id is present but empty / whitespace / null / wrong-type never passes and is never 'legacy'", () => {
  const bad: string[] = [];
  let c = 61n;
  for (const [shape, v] of BAD_STREAMS) {
    for (const [ctxName, ctx] of VERIFY_CTX) {
      const r = verifyAttestation(signedWithStreamField({ present: true, value: v as CborValue }, c++), ID, bundle(), ctx());
      if (r.composite) bad.push(`${shape} / ${ctxName}: composite true (replay=${String(r.axes.replay)})`);
      if (codes(r.perAxisErrors).includes("LEGACY_STREAM_ID_MISSING")) bad.push(`${shape} / ${ctxName}: classified as legacy`);
    }
  }
  // Multi-signer body carrying a whitespace-only stream_id, encoded as raw deterministic CBOR (not through
  // buildProtectedHeadersBytes, which the verifier patch also closes), so the VERIFIER is what decides.
  const body = cborEncodeDeterministic(new Map<CborKey, CborValue>([
    [1, EDDSA_ALG], ["issuer_id", ID.issuerId], ["key_version", 0], ["nonce", new Uint8Array(16).fill(0x77)], ["counter", 77n],
    ["timestamp", "2026-05-01T00:00:00Z"], ["bundle_version", 0], ["stream_id", " \t "],
  ]));
  const signProt = buildSignerProtectedHeadersBytes({ alg: EDDSA_ALG, issuerId: ID.issuerId, keyVersion: 0 });
  const payload = new Uint8Array([7]);
  const multi = buildCoseSign(body, payload, [{ signProtectedHeaders: signProt, signUnprotectedHeaders: new Map(),
    signature: ed25519Sign(buildMultiSignerSigStructure(body, signProt, payload), S) }]);
  for (const [ctxName, ctx] of VERIFY_CTX) {
    if (verifyMultiSignerReceipt(multi, bundle(), ctx()).composite) bad.push(`multi-signer whitespace / ${ctxName}: composite true`);
  }
  assert.deepEqual(bad, []);
});

test("R8 Three controls: a one-character stream_id is a valid stream; an ABSENT stream_id is the distinct legacy path", () => {
  const ok = verifyAttestation(signedWithStreamField({ present: true, value: "a" }, 90n), ID, bundle(),
    { currentTimestamp: NOW, replayMode: "strict", replayTracker: tracker() });
  assert.equal(ok.composite, true);
  const absent = verifyAttestation(signedWithStreamField({ present: false }, 91n), ID, bundle(),
    { currentTimestamp: NOW, replayMode: "strict", replayTracker: tracker() });
  assert.equal(absent.axes.replay, false);
  assert.ok(codes(absent.perAxisErrors).includes("LEGACY_STREAM_ID_MISSING"));
});

// ---- Four: strict with NO tracker must REJECT, never fall through to not_evaluated ------------------------------------

test("R8 Four: replayMode strict with no tracker REJECTS a stream_id receipt at every verifier entrypoint (regression guard)", () => {
  const ctx: VerificationContext = { currentTimestamp: NOW, replayMode: "strict" };
  const one = verifyAttestation(newSign1(100n), ID, bundle(), ctx);
  const multi = verifyMultiSignerReceipt(newMulti(101n), bundle(), ctx);
  const seq = verifyAttestationSequence([newSign1(102n)], ID, bundle(), { context: ctx });
  const ext = runExternalVerificationContract({ requestVersion: 1, attestationBytes: newSign1(103n), signerKeyId: ID, trustAnchorBundle: bundle(),
    verificationContext: ctx, trustAnchorVersion: "r8", issuerId: ID.issuerId, keyVersion: 0 });
  assert.deepEqual(
    { sign1: [one.axes.replay, one.composite, codes(one.perAxisErrors).includes("REPLAY_TRACKER_UNAVAILABLE")],
      multi: [multi.replay, multi.composite], sequence: seq.composite, external: ext.session.composite },
    { sign1: [false, false, true], multi: [false, false], sequence: false, external: false },
  );
});

test("R8 Four boundary: a replayMode value the verifier does not recognise (mis-cased or padded 'strict', a number) fails CLOSED", () => {
  const bad: string[] = [];
  let c = 110n;
  for (const mode of ["Strict", "STRICT", "strict ", " strict", 1]) {
    const ctx = { currentTimestamp: NOW, replayMode: mode } as unknown as VerificationContext;
    const one = verifyAttestation(newSign1(c++), ID, bundle(), ctx);
    if (one.composite) bad.push(`sign1 replayMode=${JSON.stringify(mode)}: composite true, replay=${String(one.axes.replay)}`);
    const multi = verifyMultiSignerReceipt(newMulti(c++), bundle(), ctx);
    if (multi.composite) bad.push(`multi replayMode=${JSON.stringify(mode)}: composite true, replay=${String(multi.replay)}`);
  }
  assert.deepEqual(bad, []);
});

test("R8 Four controls: strict WITH a tracker accepts; inspect without a tracker is the non-strict not_evaluated path (verifier.ts:661-668)", () => {
  assert.equal(verifyAttestation(newSign1(120n), ID, bundle(), { currentTimestamp: NOW, replayMode: "strict", replayTracker: tracker() }).composite, true);
  const inspect = verifyAttestation(newSign1(121n), ID, bundle(), { currentTimestamp: NOW, replayMode: "inspect" });
  assert.equal(inspect.axes.replay, "not_evaluated");
  assert.ok(codes(inspect.perAxisErrors).includes("REPLAY_TRACKER_UNAVAILABLE"));
});

// ---- Five: legacy history still verifies under the original five axes, replay and chain not_evaluated ----------------

test("R8 Five: legacy fixtures verify on the five original axes with replay and chain not_evaluated (LEGACY_STREAM_ID_MISSING)", () => {
  for (const fixture of [LEGACY_SIGN1, LEGACY_SIGN1_B]) {
    for (const ctx of [undefined, { currentTimestamp: NOW }, { currentTimestamp: NOW, replayMode: "legacy" as const }, { currentTimestamp: NOW, replayMode: "inspect" as const }]) {
      const r = verifyAttestation(fixture, ID, bundle(), ctx);
      const label = JSON.stringify(ctx ?? "no context");
      for (const a of ["cryptographic", "semantic", "authorization", "temporal", "revocation"] as const) assert.equal(r.axes[a], true, `${a} ${label}`);
      assert.equal(r.axes.replay, "not_evaluated", label);
      assert.equal(r.axes.chain, "not_evaluated", label);
      assert.ok(codes(r.perAxisErrors).includes("LEGACY_STREAM_ID_MISSING"), label);
      assert.equal(r.composite, true, label);
    }
  }
  const m = verifyMultiSignerReceipt(LEGACY_MULTI, bundle(), { currentTimestamp: NOW });
  assert.deepEqual([m.authorization, m.temporal, m.revocation, m.replay, m.chain, m.composite], [true, true, true, "not_evaluated", "not_evaluated", true]);
  for (const s of m.perSigner) assert.deepEqual([s.cryptographic, s.semantic], [true, true]);
});

test("R8 Five negative controls: one changed signature byte fails the legacy fixture; strict mode refuses legacy history", () => {
  const forged = LEGACY_SIGN1.slice(); forged[forged.length - 1] = (forged[forged.length - 1] as number) ^ 1;
  const f = verifyAttestation(forged, ID, bundle(), { currentTimestamp: NOW });
  assert.deepEqual([f.axes.cryptographic, f.composite], [false, false]);
  const strict = verifyAttestation(LEGACY_SIGN1, ID, bundle(), { currentTimestamp: NOW, replayMode: "strict", replayTracker: tracker() });
  assert.deepEqual([strict.axes.replay, strict.composite], [false, false]);
});

// ---- Six: mixed legacy/new sequences fail with CHAIN_BROKEN (S8-28) -----------------------------------------------------

test("R8 Six: a sequence mixing a legacy receipt and a new (stream_id) receipt fails CHAIN_BROKEN, in either order", () => {
  const linkedAfterLegacy = newSign1(200n, "r8-six", { prevHash: receiptContentHash(LEGACY_SIGN1), timestamp: "2026-05-02T00:00:00Z" });
  const genesis = newSign1(201n, "r8-six", { prevHash: null });
  for (const [label, seq] of [["legacy then new", [LEGACY_SIGN1, linkedAfterLegacy]], ["new then legacy", [genesis, LEGACY_SIGN1]]] as const) {
    const r = verifyAttestationSequence(seq, ID, bundle(), { context: { currentTimestamp: NOW } });
    assert.equal(r.chain, false, label);
    assert.equal(r.composite, false, label);
    assert.ok(r.chainErrors.some((e) => e.code === "CHAIN_BROKEN" && e.message.includes("mixed legacy/new")), label);
  }
});

test("R8 Six positive control: two new receipts on one stream, correctly linked, verify as a chain", () => {
  const g = newSign1(210n, "r8-six-ok", { prevHash: null });
  const n = newSign1(211n, "r8-six-ok", { prevHash: receiptContentHash(g), timestamp: "2026-05-02T00:00:00Z" });
  const r = verifyAttestationSequence([g, n], ID, bundle(), { context: { currentTimestamp: NOW } });
  assert.deepEqual([r.chain, r.composite, r.chainErrors.length], [true, true, 0]);
});
