// SPDX-License-Identifier: Apache-2.0
// GREEN-9 Item 1 (G7-A, P0): the external path (P8 runExternalVerificationContract) must never FINALIZE without revocation evidence,
// every registry-revocation decision (P6 isAuthorityValid, P7 adjudicateReplayAttempt, P8) goes through ONE helper
// (registryRevocationState), and a session's authority basis is derived from the session itself (sessionAuthorityBasis).
// Written BEFORE the change and run on unmodified 821269d first (logs\i1-baseline.txt). The two new helpers are looked up at run
// time so that every row reports its own true baseline result instead of the whole file failing to load.
// Synthetic keys only (derived in the test; no key file is read).
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import { ed25519PublicKey, issueAttestation, serializeKeyId } from "../src/index.ts";
import type { KeyId, TrustAnchorBundle } from "../src/index.ts";
import * as internal from "../src/internal.ts";
import { buildTrustAnchorRegistry, isAuthorityValid, runExternalVerificationContract, runOperationalVerification } from "../src/internal.ts";
import type { IssuerAuthorityNode, VerificationSession } from "../src/internal.ts";

type Basis = "REGISTRY_BACKED" | "REGISTRY_UNCONFIRMED" | "REQUEST_ONLY";
type RevState = "REVOKED" | "NOT_REVOKED" | "NO_EVIDENCE" | "NO_ENTRY" | "NO_RECORD";
const lookup = internal as unknown as Record<string, unknown>;
function basisOf(s: VerificationSession): Basis {
  const f = lookup["sessionAuthorityBasis"];
  assert.equal(typeof f, "function", "sessionAuthorityBasis is not exported from internal.ts");
  return (f as (s: VerificationSession) => Basis)(s);
}
function stateOf(reg: internal.TrustAnchorRegistry, bundleVersion: number, k: KeyId): RevState {
  const f = lookup["registryRevocationState"];
  assert.equal(typeof f, "function", "registryRevocationState is not exported from internal.ts");
  return (f as (r: internal.TrustAnchorRegistry, v: number, k: KeyId) => RevState)(reg, bundleVersion, k);
}

const secret = (n: number): Uint8Array => new Uint8Array(32).map((_, i) => (i * 5 + n) & 0xff);
const nonce = (n: number): Uint8Array => new Uint8Array(16).map((_, i) => (i + n) & 0xff);
interface Key { readonly id: KeyId; readonly sk: Uint8Array; readonly pk: Uint8Array }
const key = (n: number, issuerId: string): Key => { const sk = secret(n); return { id: { issuerId, keyVersion: 0 }, sk, pk: ed25519PublicKey(sk) }; };
const BAD = key(1, "k-bad");
const GOOD = key(2, "k-good");
const ROOT = key(3, "k-root");
const COSIGN = key(4, "k-cosigner");
const ALL = [BAD, GOOD, ROOT, COSIGN];
const str = (k: Key): string => serializeKeyId(k.id);
const bundle = (keys: Key[], revoked: Set<string> | undefined, bundleVersion = 1): TrustAnchorBundle => ({
  bundleVersion, authorizedIssuers: keys.map((k) => k.id), publicKeysByKeyId: new Map(keys.map((k) => [str(k), k.pk])),
  ...(revoked === undefined ? {} : { revokedKeyIds: revoked }),
});
const node = (k: Key, status: "ACTIVE" | "REVOKED" = "ACTIVE", publicKeyHex = "00".repeat(32)): IssuerAuthorityNode =>
  ({ issuerId: k.id.issuerId, keyVersion: 0, publicKeyHex, bundleVersion: 1, status });
const registry = (b: TrustAnchorBundle, nodes: IssuerAuthorityNode[]) => buildTrustAnchorRegistry([{
  bundle: b,
  edges: [...new Set(nodes.filter((n) => n.issuerId !== "k-root").map((n) => n.issuerId))].map((c) => ({ parentIssuerId: "k-root", parentKeyVersion: 0, childIssuerId: c, childKeyVersion: 0, bundleVersion: b.bundleVersion })),
  nodes, rootIssuerId: "k-root", rootKeyVersion: 0,
}]);
const receipt = (k: Key): Uint8Array => issueAttestation({
  issuerId: k.id.issuerId, keyVersion: 0, secretKey: k.sk, publicKey: k.pk, nonce: nonce(90), counter: 1n, timestamp: "2026-06-01T00:00:00Z",
  bundleVersion: 1, payload: new Uint8Array([9]), streamId: "g9",
});
function external(signer: Key, reqBundle: TrustAnchorBundle, reg: internal.TrustAnchorRegistry | undefined) {
  return runExternalVerificationContract({
    requestVersion: 1, attestationBytes: receipt(signer), signerKeyId: signer.id, trustAnchorBundle: reqBundle, trustAnchorVersion: "tav-1",
    issuerId: signer.id.issuerId, keyVersion: 0, ...(reg === undefined ? {} : { registry: reg }),
  });
}
const CLEAN = (): TrustAnchorBundle => bundle(ALL, new Set());
const codes = (s: VerificationSession): readonly string[] => s.failureCodes;
const sha = (s: string): string => createHash("sha256").update(s).digest("hex");

// ------------------------------------------------------------------ the P8 matrix R1..R9
test("R1 no registry, request set present and clean, valid signer: FINALIZED, basis REQUEST_ONLY, no lineageResolution", () => {
  const r = external(GOOD, CLEAN(), undefined);
  assert.equal(r.session.state, "FINALIZED");
  assert.equal(r.session.lineageResolution, undefined);
  assert.equal(basisOf(r.session), "REQUEST_ONLY");
});

test("R2 no registry, request set MISSING: NOT finalized, REVOCATION_EVIDENCE_MISSING", () => {
  const r = external(GOOD, bundle(ALL, undefined), undefined);
  assert.notEqual(r.session.state, "FINALIZED");
  assert.ok(codes(r.session).includes("REVOCATION_EVIDENCE_MISSING"), "codes: " + codes(r.session).join(","));
});

test("R3 registry supplied, both sets present and clean, signer has a node: FINALIZED, basis REGISTRY_BACKED", () => {
  const r = external(GOOD, CLEAN(), registry(CLEAN(), [node(ROOT), node(GOOD)]));
  assert.equal(r.session.state, "FINALIZED");
  assert.equal(r.session.lineageResolution?.outcome, "RESOLVED");
  assert.equal(basisOf(r.session), "REGISTRY_BACKED");
});

test("R4 (G7-A) registry supplied, REGISTRY set MISSING, request set clean: NOT finalized, REVOCATION_EVIDENCE_MISSING", () => {
  const r = external(GOOD, CLEAN(), registry(bundle(ALL, undefined), [node(ROOT), node(GOOD)]));
  assert.notEqual(r.session.state, "FINALIZED");
  assert.equal(r.session.transcript.axes.revocation, false);
  assert.equal(r.session.composite, false);
  assert.ok(codes(r.session).includes("REVOCATION_EVIDENCE_MISSING"), "codes: " + codes(r.session).join(","));
});

test("R5 registry set MISSING, request set lists the signer: NOT finalized", () => {
  const r = external(BAD, bundle(ALL, new Set([str(BAD)])), registry(bundle(ALL, undefined), [node(ROOT), node(BAD)]));
  assert.notEqual(r.session.state, "FINALIZED");
});

test("R6 registry revokes the signer (set lists it with no node; node REVOKED; node ACTIVE but set lists it), request clean: NOT finalized", () => {
  const cases: Array<[string, internal.TrustAnchorRegistry]> = [
    ["set lists signer, no node", registry(bundle(ALL, new Set([str(BAD)])), [node(ROOT)])],
    ["node REVOKED, set clean", registry(CLEAN(), [node(ROOT), node(BAD, "REVOKED")])],
    ["node ACTIVE, set lists signer (conflict)", registry(bundle(ALL, new Set([str(BAD)])), [node(ROOT), node(BAD)])],
  ];
  for (const [name, reg] of cases) assert.notEqual(external(BAD, CLEAN(), reg).session.state, "FINALIZED", name);
});

test("R7 registry has NO entry for the request bundleVersion: not finalized (pinned: TrustAnchorRegistryError is thrown, as today)", () => {
  const reg2 = buildTrustAnchorRegistry([{ bundle: bundle(ALL, new Set(), 2), nodes: [], edges: [], rootIssuerId: "k-root", rootKeyVersion: 0 }]);
  assert.throws(() => external(GOOD, CLEAN(), reg2), (e: unknown) => e instanceof internal.TrustAnchorRegistryError);
});

test("R8 registry sets present and clean, the signer has NO usable node (absent / malformed / two conflicting records): NOT finalized", () => {
  const malformed = { ...node(GOOD), status: "active" } as unknown as IssuerAuthorityNode;
  const cases: Array<[string, internal.TrustAnchorRegistry]> = [
    ["absent", registry(CLEAN(), [node(ROOT)])],
    ["malformed", registry(CLEAN(), [node(ROOT), malformed])],
    ["two conflicting ACTIVE records", registry(CLEAN(), [node(ROOT), node(GOOD, "ACTIVE", "00".repeat(32)), node(GOOD, "ACTIVE", "11".repeat(32))])],
  ];
  for (const [name, reg] of cases) {
    const r = external(GOOD, CLEAN(), reg);
    assert.notEqual(r.session.state, "FINALIZED", name);
    assert.notEqual(basisOf(r.session), "REGISTRY_BACKED", name);
  }
});

test("R9 RECORD ONLY (ADJUDICATION-REQUIRED): signer ACTIVE and NOT_REVOKED, lineage FAILED because ANOTHER key's node is REVOKED: basis REGISTRY_UNCONFIRMED", (t) => {
  const r = external(GOOD, CLEAN(), registry(CLEAN(), [node(ROOT), node(BAD, "REVOKED"), node(GOOD)]));
  t.diagnostic(`R9 recorded: session.state=${r.session.state} lineage=${String(r.session.lineageResolution?.outcome)}`);
  assert.equal(r.session.lineageResolution?.outcome, "FAILED");
  assert.equal(basisOf(r.session), "REGISTRY_UNCONFIRMED");
});

// ------------------------------------------------------------------ 1c the omission route and the basis rules
test("1c omission: the same signer, revoked in a registry but clean in the request: WITH the registry not finalized, WITHOUT it FINALIZED and REQUEST_ONLY", () => {
  const reg = registry(bundle(ALL, new Set([str(BAD)])), [node(ROOT), node(BAD)]);
  assert.notEqual(external(BAD, CLEAN(), reg).session.state, "FINALIZED");
  const omitted = external(BAD, CLEAN(), undefined);
  assert.equal(omitted.session.state, "FINALIZED");
  assert.equal(basisOf(omitted.session), "REQUEST_ONLY");
});

test("1c basis: lineage FAILED, signer not reached, or session not FINALIZED is never REGISTRY_BACKED; no lineage is REQUEST_ONLY", () => {
  const ok = external(GOOD, CLEAN(), registry(CLEAN(), [node(ROOT), node(GOOD)])).session;
  const lr = ok.lineageResolution!;
  assert.equal(basisOf({ ...ok, lineageResolution: { ...lr, outcome: "FAILED" } }), "REGISTRY_UNCONFIRMED");
  assert.equal(basisOf({ ...ok, lineageResolution: { ...lr, traversalOrder: ["k-root:0"] } }), "REGISTRY_UNCONFIRMED");
  assert.equal(basisOf({ ...ok, state: "FAILED" }), "REGISTRY_UNCONFIRMED");
  assert.equal(basisOf({ ...ok, state: "CREATED", stateTransitions: ["CREATED"] }), "REGISTRY_UNCONFIRMED");
  assert.equal(basisOf({ ...ok, keyVersion: 1 }), "REGISTRY_UNCONFIRMED", "a different key version of the same issuer is not the signer");
  const noLineage = external(GOOD, CLEAN(), undefined).session;
  assert.equal(basisOf(noLineage), "REQUEST_ONLY");
  assert.equal(basisOf({ ...noLineage, state: "FAILED" }), "REQUEST_ONLY");
});

test("1c no new stored field: R1 and R3 transcripts, transcript hashes and sessions are byte-for-byte the values of unmodified 821269d; the basis call changes nothing", () => {
  const r1 = external(GOOD, CLEAN(), undefined);
  const r3 = external(GOOD, CLEAN(), registry(CLEAN(), [node(ROOT), node(GOOD)]));
  for (const r of [r1, r3]) {
    assert.equal(r.session.transcriptHash, "ed3f40cb8b963e7e13e7109239b30d57e47d22b519900d70c52e435ce347ffa3");
    assert.equal(sha(r.serializedTranscriptHex), "28399613c65b85c331abe6c808ca8c9cb5a717f1aa62b7e0098161356a23dc19");
  }
  assert.equal(sha(JSON.stringify(r1.session)), "ceaf703e8e46fc9b42b4603f3eb1af55e4ea97798f69cf2be60789d9642cd1c2");
  assert.equal(sha(JSON.stringify(r3.session)), "084d0d689c5cbf2e4f15532ca41330d13ce1b69a99e65bc04b96aca335f8e791");
  const before = JSON.stringify(r3.session);
  basisOf(r3.session);
  assert.equal(JSON.stringify(r3.session), before);
  assert.deepEqual(Object.keys(r3.session).sort(), ["attestationHash", "composite", "failureCodes", "issuerId", "keyVersion", "lineageResolution", "sessionId", "sessionVersion", "state", "stateTransitions", "transcript", "transcriptHash", "trustAnchorVersion"]);
});

// ------------------------------------------------------------------ 1a the one helper and its states; P6/P7 decide through it
test("1a registryRevocationState: NO_ENTRY, NO_EVIDENCE, NO_RECORD, REVOKED, NOT_REVOKED; an explicit empty set is valid evidence", () => {
  assert.equal(stateOf(registry(CLEAN(), [node(ROOT), node(GOOD)]), 2, GOOD.id), "NO_ENTRY");
  assert.equal(stateOf(registry(bundle(ALL, undefined), [node(ROOT), node(GOOD)]), 1, GOOD.id), "NO_EVIDENCE");
  assert.equal(stateOf(registry(CLEAN(), [node(ROOT)]), 1, GOOD.id), "NO_RECORD");
  assert.equal(stateOf(registry(CLEAN(), [node(ROOT), node(GOOD, "ACTIVE", "00".repeat(32)), node(GOOD, "ACTIVE", "11".repeat(32))]), 1, GOOD.id), "NO_RECORD");
  assert.equal(stateOf(registry(CLEAN(), [node(ROOT), { ...node(GOOD), status: "active" } as unknown as IssuerAuthorityNode]), 1, GOOD.id), "NO_RECORD");
  assert.equal(stateOf(registry(bundle(ALL, new Set([str(GOOD)])), [node(ROOT), node(GOOD)]), 1, GOOD.id), "REVOKED", "node/set conflict resolves to REVOKED");
  assert.equal(stateOf(registry(CLEAN(), [node(ROOT), node(GOOD, "REVOKED")]), 1, GOOD.id), "REVOKED");
  assert.equal(stateOf(registry(bundle(ALL, new Set([str(GOOD)])), [node(ROOT)]), 1, GOOD.id), "REVOKED", "set alone is enough");
  assert.equal(stateOf(registry(CLEAN(), [node(ROOT), node(GOOD)]), 1, GOOD.id), "NOT_REVOKED");
});

test("1a P6 isAuthorityValid and P7 runOperationalVerification refuse every state but NOT_REVOKED (NO_RECORD with a set listing nothing)", () => {
  const regNoRecord = registry(CLEAN(), [node(ROOT)]);
  assert.equal(isAuthorityValid(regNoRecord, 1, GOOD.id), false);
  const op = runOperationalVerification({
    requestVersion: 1, attestationBytes: receipt(GOOD), signerKeyId: GOOD.id, trustAnchorBundle: CLEAN(), trustAnchorVersion: "tav-1",
    issuerId: "k-good", keyVersion: 0, registry: regNoRecord, bundleVersion: 1, nonceHex: "00".repeat(16), counter: 1n,
  });
  assert.equal(op.operationalVerdict, "FAILED");
  assert.equal(op.adjudication.authorityStatus, "UNKNOWN");
  assert.equal(isAuthorityValid(registry(CLEAN(), [node(ROOT), node(GOOD)]), 1, GOOD.id), true, "positive control");
});
