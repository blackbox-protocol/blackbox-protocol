// SPDX-License-Identifier: Apache-2.0
// Item #4 (OVERNIGHT-3): full tests for the trust list (trust-anchor registry), the network map (authority topology) and the
// verification sessions. These modules are internal in v0.1 (src/internal.ts). Written before the hardening they motivated:
// the registry copies and seals what it is given, and a session refuses a transcript whose composite contradicts its axes.
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  TOPOLOGY_FAILURE_CODES,
  TrustAnchorRegistryError,
  VERIFICATION_SESSION_STATES,
  assertResolvedTopology,
  buildTrustAnchorRegistry,
  buildVerificationSession,
  finalizeVerificationSession,
  isAuthorityValid,
  listBundleVersions,
  lookupBundle,
  resolveAuthority,
  resolveAuthorityLineage,
  sortAuthorityNodes,
  sortLineageEdges,
  topologyKeyId,
  validateTopology,
} from "../src/internal.ts";
import type {
  AuthorityLineageEdge,
  IssuerAuthorityNode,
  LineageResolutionRecord,
  RegistryEntry,
  VerificationTranscript,
} from "../src/internal.ts";
import type { TrustAnchorBundle } from "../src/index.ts";

const node = (issuerId: string, keyVersion = 0, status: "ACTIVE" | "REVOKED" = "ACTIVE", bundleVersion = 1): IssuerAuthorityNode =>
  ({ issuerId, keyVersion, publicKeyHex: "00".repeat(32), bundleVersion, status });
const edge = (p: string, c: string, bundleVersion = 1, pv = 0, cv = 0): AuthorityLineageEdge =>
  ({ parentIssuerId: p, parentKeyVersion: pv, childIssuerId: c, childKeyVersion: cv, bundleVersion });
const resolve = (nodes: IssuerAuthorityNode[], edges: AuthorityLineageEdge[], root = "root", bundleVersion = 1) =>
  resolveAuthorityLineage({ bundleVersion, rootIssuerId: root, rootKeyVersion: 0, nodes, edges });
const bundle = (bundleVersion = 1): TrustAnchorBundle => ({
  bundleVersion, authorizedIssuers: [{ issuerId: "root", keyVersion: 0 }],
  publicKeysByKeyId: new Map([["root:0", new Uint8Array(32)]]), revokedKeyIds: new Set<string>(),
});
const entry = (bundleVersion: number, nodes: IssuerAuthorityNode[], edges: AuthorityLineageEdge[]): RegistryEntry =>
  ({ bundle: bundle(bundleVersion), nodes, edges, rootIssuerId: "root", rootKeyVersion: 0 });

// ---------------------------------------------------------------- topology (the network map)
test("topology: a tree resolves, visits each node once in sorted depth-first order, and counts them", () => {
  const nodes = [node("root"), node("b"), node("a"), node("c")];
  const r = resolve(nodes, [edge("root", "b"), edge("root", "a"), edge("a", "c")]);
  assert.equal(r.outcome, "RESOLVED");
  assert.deepEqual(r.traversalOrder, ["root:0", "a:0", "c:0", "b:0"]);
  assert.equal(r.resolvedNodeCount, 4);
  assert.deepEqual(r.failures, []);
  assert.equal(r.resolutionVersion, 1);
});

test("topology: the result does not depend on the order of the input arrays, and the inputs are not changed", () => {
  const nodes = [node("root"), node("b"), node("a"), node("c")];
  const edges = [edge("root", "b"), edge("root", "a"), edge("a", "c")];
  const before = JSON.stringify([nodes, edges]);
  const r1 = resolve(nodes, edges);
  const r2 = resolve([...nodes].reverse(), [...edges].reverse());
  assert.equal(JSON.stringify(r1), JSON.stringify(r2));
  assert.equal(JSON.stringify([nodes, edges]), before);
  assert.equal(JSON.stringify(resolve(nodes, edges)), JSON.stringify(r1), "byte-identical on a second run");
  assert.deepEqual(sortAuthorityNodes(nodes).map((n) => n.issuerId), ["a", "b", "c", "root"]);
  assert.notEqual(sortAuthorityNodes(nodes), nodes);
  assert.deepEqual(sortLineageEdges(edges).map((e) => e.childIssuerId), ["c", "a", "b"]);
});

test("topology: a diamond visits the shared node once; a duplicate edge changes nothing", () => {
  const nodes = [node("root"), node("a"), node("b"), node("d")];
  const edges = [edge("root", "a"), edge("root", "b"), edge("a", "d"), edge("b", "d"), edge("a", "d")];
  const r = resolve(nodes, edges);
  assert.equal(r.outcome, "RESOLVED");
  assert.equal(r.resolvedNodeCount, 4);
  assert.equal(r.traversalOrder.filter((k) => k === "d:0").length, 1);
});

test("topology: each failure code is reported, and nothing short-circuits", () => {
  assert.deepEqual(resolve([node("a")], []).failureCodes, ["ROOT_NOT_FOUND"]);
  assert.deepEqual(resolve([], []).failureCodes, ["ROOT_NOT_FOUND"]);
  assert.deepEqual(resolve([node("root"), node("a", 0, "ACTIVE", 2)], [edge("root", "a")]).failureCodes, ["BUNDLE_VERSION_MISMATCH"]);
  assert.deepEqual(resolve([node("root"), node("a", 0, "REVOKED")], [edge("root", "a")]).failureCodes, ["REVOKED_HOP"]);
  assert.deepEqual(resolve([node("root")], [edge("ghost", "root")]).failureCodes, ["PARENT_NOT_FOUND"]);
  assert.deepEqual(resolve([node("root")], [edge("root", "ghost")]).failureCodes, ["CHILD_NOT_FOUND"]);
  assert.deepEqual(resolve([node("root"), node("a"), node("b")], [edge("root", "a"), edge("a", "b"), edge("b", "a")]).failureCodes, ["LINEAGE_CYCLE_DETECTED"]);
  assert.deepEqual(resolve([node("root"), node("lonely")], []).failureCodes, ["ORPHAN_NODE"]);
  // several at once: the code stream follows TOPOLOGY_FAILURE_CODES order, each code once, every offending node listed
  const many = resolve([node("root"), node("a", 0, "REVOKED"), node("o1"), node("o2"), node("v", 0, "ACTIVE", 9)], [edge("root", "a"), edge("root", "nope")]);
  assert.deepEqual(many.failureCodes, ["BUNDLE_VERSION_MISMATCH", "REVOKED_HOP", "CHILD_NOT_FOUND", "ORPHAN_NODE"]);
  assert.deepEqual(many.failures.filter((f) => f.code === "ORPHAN_NODE").map((f) => f.observedAtKeyId), ["o1:0", "o2:0", "v:0"]);
  assert.equal(many.outcome, "FAILED");
});

test("topology: a revoked root fails, a self-loop on a reachable node is a cycle, key versions are part of the identity", () => {
  assert.deepEqual(resolve([node("root", 0, "REVOKED")], []).failureCodes, ["REVOKED_HOP"]);
  assert.deepEqual(resolve([node("root")], [edge("root", "root")]).failureCodes, ["LINEAGE_CYCLE_DETECTED"]);
  const r = resolve([node("root"), node("a", 0), node("a", 1)], [edge("root", "a", 1, 0, 1)]);
  assert.deepEqual(r.failures.map((f) => f.observedAtKeyId), ["a:0"]);
  assert.deepEqual(r.failureCodes, ["ORPHAN_NODE"]);
  assert.notEqual(topologyKeyId("a", 1), topologyKeyId("a", 10));
});

test("topology: assertResolvedTopology returns a resolved result and throws a message naming the codes otherwise", () => {
  assert.equal(assertResolvedTopology({ bundleVersion: 1, rootIssuerId: "root", rootKeyVersion: 0, nodes: [node("root")], edges: [] }).outcome, "RESOLVED");
  assert.throws(() => assertResolvedTopology({ bundleVersion: 1, rootIssuerId: "x", rootKeyVersion: 0, nodes: [node("root")], edges: [] }),
    /ROOT_NOT_FOUND.*|ORPHAN_NODE/);
  // GREEN-6: AMBIGUOUS_NODE and MALFORMED_NODE were appended (same-key defect); the earlier seven keep their order.
  assert.deepEqual([...TOPOLOGY_FAILURE_CODES], ["ROOT_NOT_FOUND", "BUNDLE_VERSION_MISMATCH", "REVOKED_HOP", "PARENT_NOT_FOUND", "CHILD_NOT_FOUND", "LINEAGE_CYCLE_DETECTED", "ORPHAN_NODE", "AMBIGUOUS_NODE", "MALFORMED_NODE"]);
});

test("topology: a long chain resolves without losing nodes (no recursion limit trouble at 2,000 hops)", () => {
  const nodes = [node("root")];
  const edges: AuthorityLineageEdge[] = [];
  let prev = "root";
  for (let i = 0; i < 2000; i++) { const n = "n" + String(i).padStart(4, "0"); nodes.push(node(n)); edges.push(edge(prev, n)); prev = n; }
  const r = resolve(nodes, edges);
  assert.equal(r.outcome, "RESOLVED");
  assert.equal(r.resolvedNodeCount, 2001);
});

// ---------------------------------------------------------------- registry (the trust list)
test("registry: lookup, listing in ascending order, duplicates refused, misses are undefined", () => {
  const reg = buildTrustAnchorRegistry([entry(3, [node("root", 0, "ACTIVE", 3)], []), entry(1, [node("root")], [])]);
  assert.deepEqual(listBundleVersions(reg), [1, 3]);
  assert.equal(lookupBundle(reg, 1)?.bundle.bundleVersion, 1);
  assert.equal(lookupBundle(reg, 2), undefined);
  assert.throws(() => buildTrustAnchorRegistry([entry(1, [node("root")], []), entry(1, [node("root")], [])]), TrustAnchorRegistryError);
  assert.deepEqual(listBundleVersions(buildTrustAnchorRegistry([])), []);
  assert.equal(reg.registryVersion, 1);
});

test("registry: resolveAuthority and isAuthorityValid follow the topology; a failed topology validates nobody", () => {
  const good = buildTrustAnchorRegistry([entry(1, [node("root"), node("a"), node("b", 2)], [edge("root", "a"), edge("root", "b", 1, 0, 2)])]);
  assert.equal(resolveAuthority(good, 1, { issuerId: "a", keyVersion: 0 })?.issuerId, "a");
  assert.equal(resolveAuthority(good, 1, { issuerId: "a", keyVersion: 7 }), undefined);
  assert.equal(resolveAuthority(good, 2, { issuerId: "a", keyVersion: 0 }), undefined);
  assert.equal(isAuthorityValid(good, 1, { issuerId: "b", keyVersion: 2 }), true);
  assert.equal(isAuthorityValid(good, 1, { issuerId: "b", keyVersion: 0 }), false);
  assert.equal(isAuthorityValid(good, 9, { issuerId: "a", keyVersion: 0 }), false);
  const bad = buildTrustAnchorRegistry([entry(1, [node("root"), node("a"), node("orphan")], [edge("root", "a")])]);
  assert.equal(validateTopology(bad, 1).outcome, "FAILED");
  assert.equal(isAuthorityValid(bad, 1, { issuerId: "a", keyVersion: 0 }), false, "one orphan fails the whole bundle");
  assert.throws(() => validateTopology(bad, 5), TrustAnchorRegistryError);
});

test("registry: sealed after construction, changes to the caller's arrays and bundle do not reach it", () => {
  const nodes = [node("root"), node("a")];
  const edges = [edge("root", "a")];
  const b = bundle(1);
  const e: RegistryEntry = { bundle: b, nodes, edges, rootIssuerId: "root", rootKeyVersion: 0 };
  const reg = buildTrustAnchorRegistry([e]);
  nodes.push(node("intruder"));
  edges.length = 0;
  (b.revokedKeyIds as Set<string>).add("root:0");
  (b.publicKeysByKeyId as Map<string, Uint8Array> | undefined)?.delete("root:0");
  (e as { rootIssuerId: string }).rootIssuerId = "other";
  assert.equal(validateTopology(reg, 1).outcome, "RESOLVED");
  assert.equal(isAuthorityValid(reg, 1, { issuerId: "a", keyVersion: 0 }), true);
  assert.equal(resolveAuthority(reg, 1, { issuerId: "intruder", keyVersion: 0 }), undefined);
  assert.equal(lookupBundle(reg, 1)?.bundle.revokedKeyIds?.size, 0);
  assert.equal(lookupBundle(reg, 1)?.bundle.publicKeysByKeyId?.has("root:0"), true);
});

test("registry: the registry and what it hands out cannot be changed", () => {
  const reg = buildTrustAnchorRegistry([entry(1, [node("root")], [])]);
  assert.throws(() => (reg.entries as Map<number, RegistryEntry>).set(2, entry(2, [node("root")], [])), TypeError);
  assert.throws(() => (reg.entries as Map<number, RegistryEntry>).delete(1), TypeError);
  assert.throws(() => (reg.entries as Map<number, RegistryEntry>).clear(), TypeError);
  const got = lookupBundle(reg, 1) as RegistryEntry;
  assert.throws(() => (got.nodes as IssuerAuthorityNode[]).push(node("x")), TypeError);
  assert.throws(() => ((got.nodes[0]) as { status: string }).status = "REVOKED", TypeError);
  assert.throws(() => (got.bundle.revokedKeyIds as Set<string>).add("root:0"), TypeError);
  assert.throws(() => (got.bundle.publicKeysByKeyId as Map<string, Uint8Array>).set("x:0", new Uint8Array(32)), TypeError);
  assert.equal(Object.isFrozen(reg), true);
  assert.equal(validateTopology(reg, 1).outcome, "RESOLVED");
});

// ---------------------------------------------------------------- sessions
const AX_OK = { cryptographic: true, semantic: true, authorization: true, temporal: true, revocation: true, replay: "not_evaluated", chain: "not_evaluated" } as const;
const transcript = (over: Partial<VerificationTranscript> = {}): VerificationTranscript => ({
  transcriptVersion: 1, attestationHash: "ab".repeat(32), trustAnchorVersion: "1", issuerId: "root", keyVersion: 0, axes: { ...AX_OK },
  composite: true, failureCodes: [], transcriptHash: "cd".repeat(32), ...over,
});

test("session: built in CREATED, id equals the transcript hash, fields projected, and finalised once into FINALIZED or FAILED", () => {
  const s = buildVerificationSession({ transcript: transcript() });
  assert.equal(s.sessionId, "cd".repeat(32));
  assert.equal(s.state, "CREATED");
  assert.deepEqual(s.stateTransitions, ["CREATED"]);
  assert.equal(s.transcript.axes.replay, "not_evaluated");
  const f = finalizeVerificationSession(s);
  assert.equal(f.state, "FINALIZED");
  assert.deepEqual(f.stateTransitions, ["CREATED", "VERIFIED", "FINALIZED"]);
  assert.equal(f.sessionId, s.sessionId);
  assert.throws(() => finalizeVerificationSession(f), /must be CREATED/);
  const bad = transcript({ composite: false, axes: { ...AX_OK, cryptographic: false }, failureCodes: ["SIGNATURE_INVALID"] });
  const fb = finalizeVerificationSession(buildVerificationSession({ transcript: bad }));
  assert.equal(fb.state, "FAILED");
  assert.deepEqual(fb.failureCodes, ["SIGNATURE_INVALID"]);
  assert.deepEqual([...VERIFICATION_SESSION_STATES], ["CREATED", "VERIFIED", "FINALIZED", "FAILED"]);
});

test("session: the same transcript gives byte-identical sessions, and a session is not changed by the caller's transcript afterwards", () => {
  const t = transcript({ composite: false, axes: { ...AX_OK, semantic: false }, failureCodes: ["A", "B"] });
  const a = buildVerificationSession({ transcript: t });
  const b = buildVerificationSession({ transcript: t });
  assert.equal(JSON.stringify(a), JSON.stringify(b));
  (t.failureCodes as string[]).push("INTRUDER");
  assert.deepEqual(a.failureCodes, ["A", "B"]);
  assert.deepEqual(a.transcript.failureCodes, ["A", "B"]);
});

test("session: sessions are frozen, so a finalised session cannot be edited back", () => {
  const s = finalizeVerificationSession(buildVerificationSession({ transcript: transcript() }));
  assert.equal(Object.isFrozen(s), true);
  assert.throws(() => { (s as { state: string }).state = "CREATED"; }, TypeError);
  assert.throws(() => (s.failureCodes as string[]).push("x"), TypeError);
  assert.throws(() => (s.stateTransitions as string[]).pop(), TypeError);
  assert.throws(() => { (s.transcript.axes as { cryptographic: boolean }).cryptographic = false; }, TypeError);
});

test("session: missing hash or trust-anchor version is refused", () => {
  assert.throws(() => buildVerificationSession({ transcript: transcript({ transcriptHash: "" }) }), /transcriptHash is required/);
  assert.throws(() => buildVerificationSession({ transcript: transcript({ trustAnchorVersion: "" }) }), /trustAnchorVersion is required/);
});

test("session: a transcript whose composite contradicts its axes is refused in both directions", () => {
  assert.throws(() => buildVerificationSession({ transcript: transcript({ composite: true, axes: { ...AX_OK, cryptographic: false } }) }), /composite/);
  assert.throws(() => buildVerificationSession({ transcript: transcript({ composite: false }) }), /composite/);
  assert.throws(() => buildVerificationSession({ transcript: transcript({ composite: true, axes: { ...AX_OK, replay: false } }) }), /composite/);
  assert.doesNotThrow(() => buildVerificationSession({ transcript: transcript({ composite: true, axes: { ...AX_OK, replay: true, chain: true } }) }));
});

test("session: the lineage record is optional, copied, kept through finalisation, and does not decide the state", () => {
  const reg = buildTrustAnchorRegistry([entry(1, [node("root"), node("a"), node("orphan")], [edge("root", "a")])]);
  const res = validateTopology(reg, 1);
  const rec: LineageResolutionRecord = { resolutionVersion: 1, outcome: res.outcome, bundleVersion: res.bundleVersion, rootKeyId: res.rootKeyId,
    traversalOrder: [...res.traversalOrder], resolvedNodeCount: res.resolvedNodeCount, failureCodes: [...res.failureCodes] };
  assert.equal(buildVerificationSession({ transcript: transcript() }).lineageResolution, undefined);
  const s = buildVerificationSession({ transcript: transcript(), lineageResolution: rec });
  (rec.traversalOrder as string[]).push("changed");
  assert.deepEqual(s.lineageResolution?.traversalOrder, ["root:0", "a:0"]);
  const f = finalizeVerificationSession(s);
  assert.equal(f.lineageResolution?.outcome, "FAILED");
  assert.deepEqual(f.lineageResolution?.failureCodes, ["ORPHAN_NODE"]);
  assert.equal(f.state, "FINALIZED", "by design the session state follows the transcript only; a caller that needs lineage must gate on it");
});
