// SPDX-License-Identifier: Apache-2.0
// Direct tests added for ULTRA-1 Phase 2 (item 4: trust list, network map, sessions; experimental public API).
// Each test closes a gap that a planted change in the registry, the topology resolver or the session code got through
// registry-topology-session.test.ts and experimental-api.test.ts. They use the public entry "@blackbox/core/experimental".
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  TrustAnchorRegistryError,
  assertResolvedTopology,
  buildTrustAnchorRegistry,
  buildVerificationSession,
  finalizeVerificationSession,
  listBundleVersions,
  lookupBundle,
  resolveAuthorityLineage,
  sortAuthorityNodes,
  sortLineageEdges,
  topologyKeyId,
  validateTopology,
} from "@blackbox/core/experimental";
import type { AuthorityLineageEdge, IssuerAuthorityNode, RegistryEntry, VerificationTranscript } from "@blackbox/core/experimental";
import type { TrustAnchorBundle } from "@blackbox/core";

const node = (issuerId: string, keyVersion = 0, status: "ACTIVE" | "REVOKED" = "ACTIVE", bundleVersion = 1): IssuerAuthorityNode =>
  ({ issuerId, keyVersion, publicKeyHex: "00".repeat(32), bundleVersion, status });
const edge = (p: string, c: string, bundleVersion = 1, pv = 0, cv = 0): AuthorityLineageEdge =>
  ({ parentIssuerId: p, parentKeyVersion: pv, childIssuerId: c, childKeyVersion: cv, bundleVersion });
const bundle = (bundleVersion = 1): TrustAnchorBundle => ({
  bundleVersion, authorizedIssuers: [{ issuerId: "root", keyVersion: 0 }],
  publicKeysByKeyId: new Map([["root:0", Uint8Array.from([1, 2, 3, 4])]]), revokedKeyIds: new Set<string>(),
});
const entry = (bundleVersion: number, nodes: IssuerAuthorityNode[], edges: AuthorityLineageEdge[]): RegistryEntry =>
  ({ bundle: bundle(bundleVersion), nodes, edges, rootIssuerId: "root", rootKeyVersion: 0 });
const resolve = (nodes: IssuerAuthorityNode[], edges: AuthorityLineageEdge[]) =>
  resolveAuthorityLineage({ bundleVersion: 1, rootIssuerId: "root", rootKeyVersion: 0, nodes, edges });

test("U-I4-1 registry: bundle versions are listed in numeric order (2, 9, 10), not text order", () => {
  const reg = buildTrustAnchorRegistry([entry(10, [node("root", 0, "ACTIVE", 10)], []), entry(2, [node("root", 0, "ACTIVE", 2)], []), entry(9, [node("root", 0, "ACTIVE", 9)], [])]);
  assert.deepEqual(listBundleVersions(reg), [2, 9, 10]);
});

test("U-I4-2 topology: nodes and edges sort by every field in turn, key versions numerically (2 before 10)", () => {
  const nodes = [node("b", 1), node("a", 10), node("a", 2), node("b", 0), node("a", 1)];
  assert.deepEqual(sortAuthorityNodes(nodes).map((n) => n.issuerId + ":" + n.keyVersion), ["a:1", "a:2", "a:10", "b:0", "b:1"]);
  const edges = [
    edge("p", "c", 2), edge("p", "c", 1), edge("p", "c", 1, 0, 10), edge("p", "c", 1, 0, 2), edge("p", "b", 1), edge("p", "c", 1, 1, 0), edge("a", "z", 1),
  ];
  const key = (e: AuthorityLineageEdge) => `${e.parentIssuerId}:${e.parentKeyVersion}>${e.childIssuerId}:${e.childKeyVersion}@${e.bundleVersion}`;
  assert.deepEqual(sortLineageEdges(edges).map(key), ["a:0>z:0@1", "p:0>b:0@1", "p:0>c:0@1", "p:0>c:0@2", "p:0>c:2@1", "p:0>c:10@1", "p:1>c:0@1"]);
  assert.equal(topologyKeyId("root", 0), "root:0");
  assert.equal(topologyKeyId("a:b", 12), "a:b:12");
});

test("U-I4-3 topology: a revoked node is reported once and the walk goes on through it (its children are not orphans)", () => {
  const r = resolve([node("root"), node("a", 0, "REVOKED"), node("c")], [edge("root", "a"), edge("a", "c")]);
  assert.deepEqual(r.failureCodes, ["REVOKED_HOP"]);
  assert.deepEqual(r.traversalOrder, ["root:0", "a:0", "c:0"]);
  assert.equal(r.resolvedNodeCount, 3);
  assert.deepEqual(r.failures.map((f) => f.observedAtKeyId), ["a:0"]);
});

test("U-I4-4 topology: a cycle below the root is reported once at the node the back edge points to, and the rest is still walked", () => {
  const r = resolve([node("root"), node("a"), node("b"), node("z")], [edge("root", "a"), edge("a", "b"), edge("b", "a"), edge("root", "z")]);
  assert.deepEqual(r.failureCodes, ["LINEAGE_CYCLE_DETECTED"]);
  assert.deepEqual(r.failures.map((f) => f.observedAtKeyId), ["a:0"]);
  assert.deepEqual(r.traversalOrder, ["root:0", "a:0", "b:0", "z:0"]);
  assert.equal(r.outcome, "FAILED");
});

test("U-I4-5 topology: assertResolvedTopology names every failing code in the message, in code order", () => {
  assert.throws(
    () => assertResolvedTopology({ bundleVersion: 1, rootIssuerId: "root", rootKeyVersion: 0, nodes: [node("root"), node("o"), node("v", 0, "ACTIVE", 7)], edges: [] }),
    { message: "assertResolvedTopology: topology FAILED with codes [BUNDLE_VERSION_MISMATCH,ORPHAN_NODE]" },
  );
});

test("U-I4-6 registry: the key bytes and the issuer list the registry holds are copies; the caller changing its own does not reach them", () => {
  const b = bundle(1);
  const reg = buildTrustAnchorRegistry([{ bundle: b, nodes: [node("root")], edges: [], rootIssuerId: "root", rootKeyVersion: 0 }]);
  (b.publicKeysByKeyId!.get("root:0") as Uint8Array)[0] = 99;
  (b.authorizedIssuers as { issuerId: string; keyVersion: number }[])[0]!.keyVersion = 5;
  (b.authorizedIssuers as { issuerId: string; keyVersion: number }[]).push({ issuerId: "intruder", keyVersion: 0 });
  const held = lookupBundle(reg, 1)!.bundle;
  assert.deepEqual([...held.publicKeysByKeyId!.get("root:0")!], [1, 2, 3, 4]);
  assert.deepEqual(held.authorizedIssuers, [{ issuerId: "root", keyVersion: 0 }]);
  assert.throws(() => (held.authorizedIssuers as { issuerId: string; keyVersion: number }[]).push({ issuerId: "x", keyVersion: 0 }), TypeError);
  assert.throws(() => { (held.authorizedIssuers[0] as { keyVersion: number }).keyVersion = 7; }, TypeError);
});

test("U-I4-7 registry: node and edge objects the caller keeps are not the ones the registry resolves over", () => {
  const n = [node("root"), node("a")];
  const e = [edge("root", "a")];
  const reg = buildTrustAnchorRegistry([entry(1, n, e)]);
  (n[1] as { status: string }).status = "REVOKED";
  (n[0] as { issuerId: string }).issuerId = "other";
  (e[0] as { childIssuerId: string }).childIssuerId = "ghost";
  assert.equal(validateTopology(reg, 1).outcome, "RESOLVED");
  assert.notEqual(lookupBundle(reg, 1)!.nodes[1], n[1]);
  assert.notEqual(lookupBundle(reg, 1)!.edges[0], e[0]);
});

test("U-I4-8 registry: errors carry their name and a message that names the bundle version", () => {
  let e1: unknown, e2: unknown;
  try { buildTrustAnchorRegistry([entry(4, [node("root")], []), entry(4, [node("root")], [])]); } catch (e) { e1 = e; }
  try { validateTopology(buildTrustAnchorRegistry([]), 8); } catch (e) { e2 = e; }
  assert.ok(e1 instanceof TrustAnchorRegistryError && e1 instanceof Error);
  assert.equal((e1 as Error).name, "TrustAnchorRegistryError");
  assert.equal((e1 as Error).message, "duplicate bundleVersion 4 in registry");
  assert.equal((e2 as Error).message, "bundleVersion 8 not present in registry");
});

const AX = { cryptographic: true, semantic: true, authorization: true, temporal: true, revocation: true, replay: "not_evaluated", chain: "not_evaluated" } as const;
const transcript = (axes: Record<string, unknown>, composite: boolean): VerificationTranscript => ({
  transcriptVersion: 1, attestationHash: "ab".repeat(32), trustAnchorVersion: "1", issuerId: "root", keyVersion: 0,
  axes: axes as unknown as VerificationTranscript["axes"], composite, failureCodes: [], transcriptHash: "cd".repeat(32),
});

test("U-I4-9 session: a transcript that says composite true is refused when any one of the seven axes is false (each axis in turn)", () => {
  for (const axis of ["cryptographic", "semantic", "authorization", "temporal", "revocation", "replay", "chain"]) {
    assert.throws(() => buildVerificationSession({ transcript: transcript({ ...AX, [axis]: false }, true) }), /composite/, axis);
    // and the other direction: the same axes with composite false are a consistent record
    const s = buildVerificationSession({ transcript: transcript({ ...AX, [axis]: false }, false) });
    assert.equal(finalizeVerificationSession(s).state, "FAILED", axis);
  }
  // not_evaluated is not a failure for replay and chain only: it is not accepted for the five axes that are always evaluated
  for (const axis of ["cryptographic", "semantic", "authorization", "temporal", "revocation"]) {
    assert.throws(() => buildVerificationSession({ transcript: transcript({ ...AX, [axis]: "not_evaluated" }, true) }), /composite/, axis);
  }
});

test("U-I4-10 session: the session id is the transcript hash, the attestation hash is kept apart, and finalising keeps every field", () => {
  const t = transcript(AX, true);
  const s = buildVerificationSession({ transcript: t });
  assert.equal(s.sessionId, t.transcriptHash);
  assert.equal(s.attestationHash, t.attestationHash);
  assert.notEqual(s.sessionId, s.attestationHash);
  const f = finalizeVerificationSession(s);
  for (const k of ["sessionVersion", "sessionId", "trustAnchorVersion", "attestationHash", "transcriptHash", "issuerId", "keyVersion", "composite"] as const) {
    assert.equal(f[k], s[k], k);
  }
  assert.deepEqual(f.transcript, s.transcript);
  assert.equal(f.sessionVersion, 1);
});
