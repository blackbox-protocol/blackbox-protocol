// SPDX-License-Identifier: Apache-2.0
// GREEN-7 item 1 (P0): revocation reachability. For every reachable public path that can lead to an authorization decision in
// packages/core/src (see items/1-callgraph.md, paths P1..P10), a key revoked by the supplied authoritative state must be REJECTED
// end to end, a valid key must still be authorized (positive control), and revocation evidence that is forged, malformed,
// stale, wrong-issuer or conflicting must neither authorize a revoked key nor revoke an unrelated valid key through the
// per-key revocation set. Synthetic keys only (derived in the test, no secret read).
//
// Who authenticates provenance (stated, not assumed): nothing in this package signs or verifies a revocation list or a registry.
// The bundle and the registry are caller-supplied, trusted-at-supply local data. Forged or malformed records in the REGISTRY can
// therefore only DENY (the bundle fails as a whole, DOS-DOCUMENTED below); they cannot grant authority. Forged entries in the
// bundle's revokedKeyIds revoke exactly the key they name (exact string identity) and nothing else.
import { test } from "node:test";
import assert from "node:assert/strict";

import { adjudicateReplayAttempt, resolveReplayAuthority } from "../src/replay-adjudication.ts"; // not public (API manifest REMOVE)
import { evaluateRevocationAxis } from "../src/internal.ts"; // INTERNAL per the API manifest (not a public export)
import {
  composeVerdict,
  ed25519PublicKey,
  issueAttestation,
  issueMultiSignerAttestation,
  parseEnvelope,
  serializeKeyId,
  verifyAttestation,
  verifyAttestationSequence,
  verifyMultiSignerReceipt,
} from "../src/index.ts";
import type { KeyId, TrustAnchorBundle } from "../src/index.ts";
import {
  buildTrustAnchorRegistry,
  isAuthorityValid,
  runExternalVerificationContract,
  runOperationalVerification,
} from "../src/internal.ts";
import type { AuthorityLineageEdge, IssuerAuthorityNode } from "../src/internal.ts";

const secret = (n: number): Uint8Array => new Uint8Array(32).map((_, i) => (i * 5 + n) & 0xff);
const nonce = (n: number): Uint8Array => new Uint8Array(16).map((_, i) => (i + n) & 0xff);
interface Key { readonly id: KeyId; readonly sk: Uint8Array; readonly pk: Uint8Array }
const key = (n: number, issuerId: string): Key => { const sk = secret(n); return { id: { issuerId, keyVersion: 0 }, sk, pk: ed25519PublicKey(sk) }; };
const BAD = key(1, "k-bad");
const GOOD = key(2, "k-good");
const ROOT = key(3, "k-root");
const COSIGN = key(4, "k-cosigner");
const str = (k: Key): string => serializeKeyId(k.id);

const receipt = (k: Key, n = 1, counter = 1n): Uint8Array => issueAttestation({
  issuerId: k.id.issuerId, keyVersion: 0, secretKey: k.sk, publicKey: k.pk, nonce: nonce(n), counter, timestamp: "2026-06-01T00:00:00Z",
  bundleVersion: 1, payload: new Uint8Array([9]), streamId: "reach",
});
const bundle = (keys: Key[], revoked: Set<string> | undefined): TrustAnchorBundle => ({
  bundleVersion: 1, authorizedIssuers: keys.map((k) => k.id), publicKeysByKeyId: new Map(keys.map((k) => [str(k), k.pk])),
  ...(revoked === undefined ? {} : { revokedKeyIds: revoked }),
});
const ALL = [BAD, GOOD, ROOT, COSIGN];
const node = (k: Key, status: "ACTIVE" | "REVOKED" = "ACTIVE"): IssuerAuthorityNode =>
  ({ issuerId: k.id.issuerId, keyVersion: 0, publicKeyHex: "00".repeat(32), bundleVersion: 1, status });
const edge = (p: Key, c: Key): AuthorityLineageEdge =>
  ({ parentIssuerId: p.id.issuerId, parentKeyVersion: 0, childIssuerId: c.id.issuerId, childKeyVersion: 0, bundleVersion: 1 });
const registry = (b: TrustAnchorBundle, nodes: IssuerAuthorityNode[]) => buildTrustAnchorRegistry([{
  bundle: b, nodes, edges: nodes.filter((n) => n.issuerId !== "k-root").map((n) => ({ parentIssuerId: "k-root", parentKeyVersion: 0, childIssuerId: n.issuerId, childKeyVersion: 0, bundleVersion: 1 })),
  rootIssuerId: "k-root", rootKeyVersion: 0,
}]);
void edge;

// ------------------------------------------------------------------ P1 verifyAttestation (the verifier every other path reuses)
test("P1 verifyAttestation: a revoked key is rejected on the revocation axis; a valid key is authorized; the verdict names the axis", () => {
  const rev = new Set([str(BAD)]);
  const bad = verifyAttestation(receipt(BAD), BAD.id, bundle(ALL, rev));
  assert.equal(bad.axes.revocation, false);
  assert.equal(bad.composite, false);
  assert.ok(bad.perAxisErrors.some((e) => e.axis === "revocation" && e.code === "KEY_REVOKED"));
  const good = verifyAttestation(receipt(GOOD), GOOD.id, bundle(ALL, rev));
  assert.equal(good.axes.revocation, true);
  assert.equal(good.composite, true, "an unrelated revoked key does not revoke a valid key");
});

test("P1 verifyAttestation: missing revocation evidence fails closed; an explicit empty set is valid evidence", () => {
  assert.equal(verifyAttestation(receipt(GOOD), GOOD.id, bundle(ALL, undefined)).composite, false);
  assert.equal(verifyAttestation(receipt(GOOD), GOOD.id, bundle(ALL, new Set())).composite, true);
});

test("P1 provenance negatives: unsigned, stale and wrong-issuer revocation entries behave exactly as stated (exact identity, no time model)", () => {
  // unsigned evidence is taken as supplied: the named key is revoked
  assert.equal(verifyAttestation(receipt(BAD), BAD.id, bundle(ALL, new Set([str(BAD)]))).composite, false);
  // stale: the receipt is dated before any revocation could be; revocation has no time model, so the old receipt is still rejected
  const old = issueAttestation({ issuerId: "k-bad", keyVersion: 0, secretKey: BAD.sk, publicKey: BAD.pk, nonce: nonce(5), counter: 1n,
    timestamp: "2001-01-01T00:00:00Z", bundleVersion: 1, payload: new Uint8Array([1]), streamId: "reach" });
  assert.equal(verifyAttestation(old, BAD.id, bundle(ALL, new Set([str(BAD)]))).composite, false);
  // wrong issuer / wrong version / lookalikes name another key: they neither revoke k-bad nor k-good
  for (const entry of ["k-other:0", "k-bad:1", "K-BAD:0", "k-bad:00", "k-bad:0 ", " k-bad:0", "k-bad", "k-bad:0\u0000", "k‑bad:0"]) {
    assert.equal(verifyAttestation(receipt(GOOD), GOOD.id, bundle(ALL, new Set([entry]))).composite, true, "entry " + JSON.stringify(entry) + " must not revoke k-good");
    assert.equal(verifyAttestation(receipt(BAD), BAD.id, bundle(ALL, new Set([entry]))).axes.revocation, true, "entry " + JSON.stringify(entry) + " names a different key than k-bad:0");
  }
});

test("P1 (ii): forged or malformed revocation entries cannot revoke an unrelated valid key", () => {
  const junk = new Set<string>(["", ":", "::0", "k-good", "k-good:", "k-good:-0", "k-good:0x0", "k-good: 0", "K-GOOD:0", "k-goo:0", "k-good:00", "__proto__", "constructor"]);
  const r = verifyAttestation(receipt(GOOD), GOOD.id, bundle(ALL, junk));
  assert.equal(r.axes.revocation, true);
  assert.equal(r.composite, true);
});

// ------------------------------------------------------------------ P2 verifyAttestationSequence
test("P2 verifyAttestationSequence: a revoked signer fails every receipt and the composite; a valid signer passes", () => {
  const rev = new Set([str(BAD)]);
  const seqBad = verifyAttestationSequence([receipt(BAD, 11, 1n)], BAD.id, bundle(ALL, rev));
  assert.equal(seqBad.composite, false);
  assert.equal(seqBad.receiptResults[0]!.axes.revocation, false);
  const seqGood = verifyAttestationSequence([receipt(GOOD, 12, 1n)], GOOD.id, bundle(ALL, rev));
  assert.equal(seqGood.composite, true);
});

// ------------------------------------------------------------------ P3 verifyMultiSignerReceipt (body issuer AND every cosigner)
const multi = (body: Key, cos: Key[]): Uint8Array => issueMultiSignerAttestation({
  issuerId: body.id.issuerId, keyVersion: 0, secretKey: body.sk, publicKey: body.pk, nonce: nonce(20), counter: 1n, timestamp: "2026-06-01T00:00:00Z",
  bundleVersion: 1, payload: new Uint8Array([7]), streamId: "reach-m",
  cosigners: cos.map((c) => ({ issuerId: c.id.issuerId, keyVersion: 0, secretKey: c.sk, publicKey: c.pk })),
});
test("P3 verifyMultiSignerReceipt: a revoked body issuer, or a revoked cosigner, rejects the receipt; all-valid and unrelated revocation pass", () => {
  const r = multi(GOOD, [COSIGN]);
  assert.equal(verifyMultiSignerReceipt(r, bundle(ALL, new Set())).composite, true);
  assert.equal(verifyMultiSignerReceipt(r, bundle(ALL, new Set([str(BAD)]))).composite, true, "unrelated revocation");
  const bodyRev = verifyMultiSignerReceipt(r, bundle(ALL, new Set([str(GOOD)])));
  assert.equal(bodyRev.composite, false); assert.equal(bodyRev.revocation, false);
  const cosRev = verifyMultiSignerReceipt(r, bundle(ALL, new Set([str(COSIGN)])));
  assert.equal(cosRev.composite, false); assert.equal(cosRev.revocation, false, "a revoked cosigner fails the receipt-level revocation axis");
  assert.equal(verifyMultiSignerReceipt(r, bundle(ALL, undefined)).composite, false, "missing evidence fails closed");
});

// ------------------------------------------------------------------ P4/P5 composeVerdict and the axis primitive
test("P4 composeVerdict and P5 evaluateRevocationAxis: revocation false always makes the composite false; the primitive rejects revoked and missing evidence", () => {
  const ok = { cryptographic: true, semantic: true, authorization: true, temporal: true, revocation: true, replay: "not_evaluated", chain: "not_evaluated" } as const;
  assert.equal(composeVerdict(ok).composite, true);
  assert.equal(composeVerdict({ ...ok, revocation: false }).composite, false);
  const env = parseEnvelope(receipt(BAD));
  assert.equal(evaluateRevocationAxis(env, bundle(ALL, new Set([str(BAD)]))), false);
  assert.equal(evaluateRevocationAxis(env, bundle(ALL, undefined)), false);
  assert.equal(evaluateRevocationAxis(env, bundle(ALL, new Set())), true);
});

// ------------------------------------------------------------------ P6 isAuthorityValid (experimental public API)
test("P6 isAuthorityValid: a key listed in the registry bundle's revocation set is NOT valid even when its node is ACTIVE; unrelated keys stay valid", () => {
  const b = bundle(ALL, new Set([str(BAD)]));
  const reg = registry(b, [node(ROOT), node(BAD), node(GOOD)]);
  assert.equal(isAuthorityValid(reg, 1, GOOD.id), true, "valid key, unrelated revocation");
  assert.equal(isAuthorityValid(reg, 1, BAD.id), false, "revoked by the registry's own revocation set, node still ACTIVE");
});

test("P6 isAuthorityValid: a REVOKED node and a node-and-set conflict reject; a registry bundle with no revocation set fails closed", () => {
  const regNode = registry(bundle(ALL, new Set()), [node(ROOT), node(BAD, "REVOKED"), node(GOOD)]);
  assert.equal(isAuthorityValid(regNode, 1, BAD.id), false);
  const regMissing = registry(bundle(ALL, undefined), [node(ROOT), node(GOOD)]);
  assert.equal(isAuthorityValid(regMissing, 1, GOOD.id), false, "missing revocation evidence cannot confirm authority");
  const regOk = registry(bundle(ALL, new Set()), [node(ROOT), node(GOOD)]);
  assert.equal(isAuthorityValid(regOk, 1, GOOD.id), true);
});

// ------------------------------------------------------------------ P7 runOperationalVerification
function operational(signer: Key, reqBundle: TrustAnchorBundle, reg: ReturnType<typeof registry>) {
  return runOperationalVerification({
    requestVersion: 1, attestationBytes: receipt(signer, 30), signerKeyId: signer.id, trustAnchorBundle: reqBundle, trustAnchorVersion: "tav-1",
    issuerId: signer.id.issuerId, keyVersion: 0, registry: reg, bundleVersion: 1, nonceHex: "00".repeat(16), counter: 1n,
  });
}
test("P7 runOperationalVerification: revoked in the registry node, or in the request bundle, or in the registry bundle's set, is FAILED; valid is RESOLVED", () => {
  const clean = bundle(ALL, new Set());
  const ok = operational(GOOD, clean, registry(clean, [node(ROOT), node(GOOD)]));
  assert.equal(ok.operationalVerdict, "RESOLVED");
  assert.equal(operational(BAD, clean, registry(clean, [node(ROOT), node(BAD, "REVOKED")])).operationalVerdict, "FAILED", "registry node REVOKED");
  assert.equal(operational(BAD, bundle(ALL, new Set([str(BAD)])), registry(clean, [node(ROOT), node(BAD)])).operationalVerdict, "FAILED", "request bundle revocation set");
  assert.equal(operational(BAD, clean, registry(bundle(ALL, new Set([str(BAD)])), [node(ROOT), node(BAD)])).operationalVerdict, "FAILED", "registry bundle revocation set, request bundle clean");
});

test("P7 runOperationalVerification: a registry whose bundle carries no revocation set cannot confirm authority (UNKNOWN, FAILED) even for a valid key", () => {
  const clean = bundle(ALL, new Set());
  const r = operational(GOOD, clean, registry(bundle(ALL, undefined), [node(ROOT), node(GOOD)]));
  assert.equal(r.adjudication.authorityStatus, "UNKNOWN");
  assert.equal(r.operationalVerdict, "FAILED");
  assert.ok(r.adjudication.failureCodes.includes("AUTHORITY_REVOKED"));
});

// ------------------------------------------------------------------ P8 runExternalVerificationContract
function external(signer: Key, reqBundle: TrustAnchorBundle, reg: ReturnType<typeof registry> | undefined) {
  return runExternalVerificationContract({
    requestVersion: 1, attestationBytes: receipt(signer, 40), signerKeyId: signer.id, trustAnchorBundle: reqBundle, trustAnchorVersion: "tav-1",
    issuerId: signer.id.issuerId, keyVersion: 0, ...(reg === undefined ? {} : { registry: reg }),
  });
}
test("P8 runExternalVerificationContract: a key revoked by the supplied registry (node REVOKED, or the registry bundle's set) is not finalized even when the request bundle lists no revocation", () => {
  const clean = bundle(ALL, new Set());
  assert.equal(external(GOOD, clean, registry(clean, [node(ROOT), node(GOOD)])).session.state, "FINALIZED", "valid key still finalizes");
  assert.equal(external(GOOD, clean, undefined).session.state, "FINALIZED", "no registry: unchanged");
  assert.equal(external(BAD, clean, registry(clean, [node(ROOT), node(BAD, "REVOKED")])).session.state, "FAILED", "registry node REVOKED");
  assert.equal(external(BAD, clean, registry(bundle(ALL, new Set([str(BAD)])), [node(ROOT), node(BAD)])).session.state, "FAILED", "registry bundle revocation set");
  assert.equal(external(BAD, bundle(ALL, new Set([str(BAD)])), registry(clean, [node(ROOT), node(BAD)])).session.state, "FAILED", "request bundle revocation set (existing behaviour)");
});

test("P8 provenance (ii): a registry that revokes key A does not revoke the unrelated valid signer B's session (no collateral revocation); the lineage record still says FAILED", () => {
  const clean = bundle(ALL, new Set());
  const r = external(GOOD, clean, registry(clean, [node(ROOT), node(BAD, "REVOKED"), node(GOOD)]));
  assert.equal(r.session.state, "FINALIZED");
  assert.equal(r.session.lineageResolution?.outcome, "FAILED");
});

// ------------------------------------------------------------------ P9 adjudication and the replay-authority lookup (public)
test("P9 resolveReplayAuthority / adjudicateReplayAttempt: duplicate conflicting records for the signer give the same result in either input order and never ACTIVE", () => {
  const clean = bundle(ALL, new Set());
  const a = registry(clean, [node(ROOT), node(GOOD, "ACTIVE"), node(GOOD, "REVOKED")]);
  const b = registry(clean, [node(ROOT), node(GOOD, "REVOKED"), node(GOOD, "ACTIVE")]);
  const run = (reg: typeof a) => adjudicateReplayAttempt({ attestationHash: "ab".repeat(32), signerKeyId: GOOD.id, nonceHex: "00".repeat(16), counter: 1n, registry: reg, bundleVersion: 1 });
  const ra = run(a); const rb = run(b);
  assert.equal(JSON.stringify(ra), JSON.stringify(rb), "input order must not change the adjudication");
  assert.equal(ra.verdict, "FAILED");
  assert.notEqual(ra.authorityStatus, "ACTIVE");
  assert.equal(resolveReplayAuthority(a, 1, GOOD.id)?.status === "ACTIVE", false);
  assert.equal(resolveReplayAuthority(b, 1, GOOD.id)?.status === "ACTIVE", false);
});

// ------------------------------------------------------------------ P10 DOS-DOCUMENTED (denial, never escalation)
test("P10 DOS-DOCUMENTED: a forged or malformed registry record can only DENY (the bundle fails as a whole); it never authorizes a revoked key", () => {
  const clean = bundle(ALL, new Set());
  const forged = { ...node(GOOD), status: "revoked" } as unknown as IssuerAuthorityNode; // unknown status: never ACTIVE
  const reg = registry(clean, [node(ROOT), node(BAD, "REVOKED"), forged]);
  assert.equal(isAuthorityValid(reg, 1, BAD.id), false);
  assert.equal(isAuthorityValid(reg, 1, GOOD.id), false, "documented: one malformed record denies the whole bundle (fail closed); this is denial, not escalation");
});
