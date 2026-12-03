// SPDX-License-Identifier: Apache-2.0
// GREEN-6 item 4 (P0): two authority nodes with the same key id (REVOKED vs ACTIVE) must not resolve by input order.
// Intended rules, read from docs/internal/REGISTRY-TOPOLOGY-SESSIONS.md and topology.ts (not guessed):
//  - "The result is the same for any order of the input arrays" (documented property of the resolver).
//  - REVOKED: "present in the bundle, but traversal through this node fails". Everything fails closed.
//  - The spec defines NO verified chronological transition (nodes carry no time, no signature, no supersession), so a key id
//    that is described by two DIFFERENT records is ambiguous and is rejected (AMBIGUOUS_NODE); a REVOKED record never loses to an
//    ACTIVE one. Identical duplicate records are not a conflict.
//  - Identity is the exact (issuerId, keyVersion): no case folding, no Unicode normalisation (a lookalike id is another identity).
//  - A node with a missing/invalid id or an unknown status is MALFORMED_NODE and is never usable (an unknown status such as
//    "revoked" must not count as ACTIVE).
// Written before the fix; it fails on the unfixed resolver.
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  TOPOLOGY_FAILURE_CODES,
  buildTrustAnchorRegistry,
  isAuthorityValid,
  resolveAuthority,
  resolveAuthorityLineage,
  sortAuthorityNodes,
  validateTopology,
} from "../src/internal.ts";
import type { AuthorityLineageEdge, IssuerAuthorityNode, RegistryEntry } from "../src/internal.ts";
import type { TrustAnchorBundle } from "../src/index.ts";

const node = (issuerId: string, keyVersion = 0, status: "ACTIVE" | "REVOKED" = "ACTIVE", bundleVersion = 1, publicKeyHex = "00".repeat(32)): IssuerAuthorityNode =>
  ({ issuerId, keyVersion, publicKeyHex, bundleVersion, status });
const edge = (p: string, c: string, bundleVersion = 1, pv = 0, cv = 0): AuthorityLineageEdge =>
  ({ parentIssuerId: p, parentKeyVersion: pv, childIssuerId: c, childKeyVersion: cv, bundleVersion });
const resolve = (nodes: unknown[], edges: AuthorityLineageEdge[], root = "root") =>
  resolveAuthorityLineage({ bundleVersion: 1, rootIssuerId: root, rootKeyVersion: 0, nodes: nodes as IssuerAuthorityNode[], edges });
const bundle = (): TrustAnchorBundle => ({
  bundleVersion: 1, authorizedIssuers: [{ issuerId: "root", keyVersion: 0 }],
  publicKeysByKeyId: new Map([["root:0", new Uint8Array(32)]]), revokedKeyIds: new Set<string>(),
});
const registryOf = (nodes: unknown[], edges: AuthorityLineageEdge[]) =>
  buildTrustAnchorRegistry([{ bundle: bundle(), nodes: nodes as IssuerAuthorityNode[], edges, rootIssuerId: "root", rootKeyVersion: 0 } as RegistryEntry]);
const perms = <T,>(a: T[]): T[][] => a.length <= 1 ? [a] : a.flatMap((x, i) => perms([...a.slice(0, i), ...a.slice(i + 1)]).map((p) => [x, ...p]));
const json = (x: unknown): string => JSON.stringify(x);

test("same-key: REVOKED first or ACTIVE first gives the SAME result, which is a failure naming both problems", () => {
  const revoked = node("a", 0, "REVOKED");
  const active = node("a", 0, "ACTIVE");
  const edges = [edge("root", "a")];
  const r1 = resolve([node("root"), revoked, active], edges);
  const r2 = resolve([node("root"), active, revoked], edges);
  assert.equal(json(r1), json(r2), "input order must not change the result");
  assert.equal(r1.outcome, "FAILED");
  assert.ok(r1.failureCodes.includes("AMBIGUOUS_NODE" as never), "conflict is reported as ambiguous");
  assert.ok(r1.failureCodes.includes("REVOKED_HOP"), "the revoked record is never overridden");
});

test("same-key: every permutation of a conflicting node list gives one identical result", () => {
  const nodes = [node("root"), node("a", 0, "REVOKED"), node("a", 0, "ACTIVE"), node("b", 0, "ACTIVE", 1, "11".repeat(32)), node("b", 0, "ACTIVE", 1, "22".repeat(32))];
  const edges = [edge("root", "a"), edge("root", "b")];
  const results = new Set(perms(nodes).map((p) => json(resolve(p, edges))));
  assert.equal(results.size, 1);
});

test("same-key: ACTIVE never overrides REVOKED for the same key, at the registry level in both orders", () => {
  for (const order of [[node("root"), node("a", 0, "REVOKED"), node("a", 0, "ACTIVE")], [node("root"), node("a", 0, "ACTIVE"), node("a", 0, "REVOKED")]]) {
    const reg = registryOf(order, [edge("root", "a")]);
    assert.equal(isAuthorityValid(reg, 1, { issuerId: "a", keyVersion: 0 }), false);
    assert.equal(isAuthorityValid(reg, 1, { issuerId: "root", keyVersion: 0 }), false, "a conflicting bundle fails closed as a whole");
    assert.equal(resolveAuthority(reg, 1, { issuerId: "a", keyVersion: 0 }), undefined, "an ambiguous key id yields no authority node");
    assert.ok(validateTopology(reg, 1).failureCodes.includes("AMBIGUOUS_NODE" as never));
  }
});

test("same-key: identical duplicate records are not a conflict (and a duplicate REVOKED stays revoked)", () => {
  const dupActive = resolve([node("root"), node("a"), node("a")], [edge("root", "a")]);
  assert.equal(dupActive.outcome, "RESOLVED");
  const dupRevoked = resolve([node("root"), node("a", 0, "REVOKED"), node("a", 0, "REVOKED")], [edge("root", "a")]);
  assert.deepEqual(dupRevoked.failureCodes, ["REVOKED_HOP"]);
  assert.equal(dupRevoked.failures.filter((f) => f.code === "REVOKED_HOP").length, 1);
});

test("same-key: conflicting issuer key material (same id, two public keys, both ACTIVE) is ambiguous in every order", () => {
  const k1 = node("a", 0, "ACTIVE", 1, "11".repeat(32));
  const k2 = node("a", 0, "ACTIVE", 1, "22".repeat(32));
  const edges = [edge("root", "a")];
  const r1 = resolve([node("root"), k1, k2], edges);
  const r2 = resolve([node("root"), k2, k1], edges);
  assert.equal(json(r1), json(r2));
  assert.equal(r1.outcome, "FAILED");
  assert.ok(r1.failureCodes.includes("AMBIGUOUS_NODE" as never));
});

test("same-key: a conflicting node record with a different bundle version is still reported", () => {
  const r = resolve([node("root"), node("a", 0, "ACTIVE", 1), node("a", 0, "ACTIVE", 2)], [edge("root", "a")]);
  assert.equal(r.outcome, "FAILED");
  assert.ok(r.failureCodes.includes("AMBIGUOUS_NODE" as never));
  assert.ok(r.failureCodes.includes("BUNDLE_VERSION_MISMATCH"));
});

test("same-key: a conflicting ROOT (revoked and active) fails and reports the revoked hop", () => {
  const r1 = resolve([node("root", 0, "ACTIVE"), node("root", 0, "REVOKED")], []);
  const r2 = resolve([node("root", 0, "REVOKED"), node("root", 0, "ACTIVE")], []);
  assert.equal(json(r1), json(r2));
  assert.equal(r1.outcome, "FAILED");
  assert.ok(r1.failureCodes.includes("REVOKED_HOP"));
  assert.ok(r1.failureCodes.includes("AMBIGUOUS_NODE" as never));
});

test("same-key: timestamps, supersession flags and signatures on a record do not decide anything (no verified transition is defined)", () => {
  const revoked = { ...node("a", 0, "REVOKED"), revokedAt: "2026-01-01T00:00:00Z", signature: "deadbeef" };
  const reactivation = { ...node("a", 0, "ACTIVE"), activatedAt: "2099-01-01T00:00:00Z", supersedes: "a:0", reactivates: true, signature: "00" };
  const edges = [edge("root", "a")];
  const r1 = resolve([node("root"), revoked, reactivation], edges);
  const r2 = resolve([node("root"), reactivation, revoked], edges);
  assert.equal(json(r1), json(r2));
  assert.equal(r1.outcome, "FAILED");
  assert.ok(r1.failureCodes.includes("AMBIGUOUS_NODE" as never));
  assert.ok(r1.failureCodes.includes("REVOKED_HOP"));
});

test("same-key: a forged REVOKED record (bogus signature) fails closed; it never produces a RESOLVED result or grants anything", () => {
  const forged = { ...node("a", 0, "REVOKED"), signature: "not-a-signature" };
  const r = resolve([node("root"), node("a"), forged], [edge("root", "a")]);
  assert.equal(r.outcome, "FAILED");
  assert.ok(!r.traversalOrder.includes("a:0") || r.failureCodes.includes("REVOKED_HOP"));
  const reg = registryOf([node("root"), node("a"), forged], [edge("root", "a")]);
  assert.equal(isAuthorityValid(reg, 1, { issuerId: "a", keyVersion: 0 }), false);
});

test("same-key: missing or invalid ids are MALFORMED_NODE and never usable (an issuer named 'undefined' is not a missing id)", () => {
  const bad: unknown[] = [
    { keyVersion: 0, publicKeyHex: "00", bundleVersion: 1, status: "ACTIVE" },
    { issuerId: "", keyVersion: 0, publicKeyHex: "00", bundleVersion: 1, status: "ACTIVE" },
    { issuerId: "x", publicKeyHex: "00", bundleVersion: 1, status: "ACTIVE" },
    { issuerId: "x", keyVersion: -1, publicKeyHex: "00", bundleVersion: 1, status: "ACTIVE" },
    { issuerId: "x", keyVersion: 1.5, publicKeyHex: "00", bundleVersion: 1, status: "ACTIVE" },
    { issuerId: "x", keyVersion: "0", publicKeyHex: "00", bundleVersion: 1, status: "ACTIVE" },
    { issuerId: 7, keyVersion: 0, publicKeyHex: "00", bundleVersion: 1, status: "ACTIVE" },
    null,
  ];
  for (const b of bad) {
    const r = resolve([node("root"), b], [edge("root", "undefined")]);
    assert.equal(r.outcome, "FAILED", JSON.stringify(b));
    assert.ok(r.failureCodes.includes("MALFORMED_NODE" as never), JSON.stringify(b));
    // the (pre-existing) walk lists a ghost child named by an edge; what matters is that no authority results from it
    const reg = registryOf([node("root"), b], [edge("root", "undefined")]);
    assert.equal(isAuthorityValid(reg, 1, { issuerId: "undefined", keyVersion: 0 }), false);
    assert.equal(resolveAuthority(reg, 1, { issuerId: "undefined", keyVersion: 0 }), undefined, "a malformed record is not an authority node");
  }
  // an edge to a real issuer called "undefined" is unaffected by the malformed record
  assert.equal(resolve([node("root"), node("undefined")], [edge("root", "undefined")]).outcome, "RESOLVED");
});

test("same-key: an unknown or differently written status is MALFORMED_NODE, never ACTIVE (case and encoding variants of REVOKED)", () => {
  for (const status of ["revoked", "Revoked", "REVOKED ", " REVOKED", "ACTIVE ", "active", "", "RЕVOKED" /* Cyrillic E */, null, undefined, 1]) {
    const r = resolve([node("root"), { ...node("a"), status }], [edge("root", "a")]);
    assert.equal(r.outcome, "FAILED", String(status));
    assert.ok(r.failureCodes.includes("MALFORMED_NODE" as never), String(status));
  }
});

test("same-key: identity is the exact string; a lookalike id (case, Unicode normalisation form) is another identity and overrides nothing", () => {
  const nfc = "é"; const nfd = "é";
  assert.notEqual(nfc, nfd);
  const nodes = [node("root"), node(nfc, 0, "REVOKED"), node(nfd, 0, "ACTIVE"), node("Root", 0, "ACTIVE")];
  const edges = [edge("root", nfc), edge("root", nfd), edge("root", "Root")];
  for (const p of perms(nodes)) {
    const reg = registryOf(p, edges);
    assert.equal(isAuthorityValid(reg, 1, { issuerId: nfd, keyVersion: 0 }), false, "the bundle has a revoked hop");
    assert.equal(resolveAuthority(reg, 1, { issuerId: nfc, keyVersion: 0 })?.status, "REVOKED");
    assert.equal(resolveAuthority(reg, 1, { issuerId: nfd, keyVersion: 0 })?.status, "ACTIVE");
    assert.equal(resolveAuthority(reg, 1, { issuerId: "Root", keyVersion: 0 })?.issuerId, "Root");
    assert.equal(resolveAuthority(reg, 1, { issuerId: "ROOT", keyVersion: 0 }), undefined);
  }
  const r = resolve(nodes, edges);
  assert.ok(r.failureCodes.includes("REVOKED_HOP"));
  assert.ok(!r.failureCodes.includes("AMBIGUOUS_NODE" as never), "different strings are different identities, not a conflict");
});

test("same-key: sortAuthorityNodes is a total order (ties on the key id are broken by content, REVOKED first)", () => {
  const a = node("a", 0, "ACTIVE");
  const r = node("a", 0, "REVOKED");
  const k = node("a", 0, "ACTIVE", 1, "ff".repeat(32));
  const expected = json(sortAuthorityNodes([a, r, k]));
  for (const p of perms([a, r, k])) assert.equal(json(sortAuthorityNodes(p)), expected);
  assert.equal(sortAuthorityNodes([a, r])[0]!.status, "REVOKED");
});

test("same-key: the closed failure-code list gains AMBIGUOUS_NODE and MALFORMED_NODE at the end and nothing else changes", () => {
  assert.deepEqual([...TOPOLOGY_FAILURE_CODES], ["ROOT_NOT_FOUND", "BUNDLE_VERSION_MISMATCH", "REVOKED_HOP", "PARENT_NOT_FOUND", "CHILD_NOT_FOUND",
    "LINEAGE_CYCLE_DETECTED", "ORPHAN_NODE", "AMBIGUOUS_NODE", "MALFORMED_NODE"]);
});

test("same-key: ordinary non-conflicting topologies still resolve exactly as before", () => {
  const r = resolve([node("root"), node("b"), node("a"), node("c")], [edge("root", "b"), edge("root", "a"), edge("a", "c")]);
  assert.equal(r.outcome, "RESOLVED");
  assert.deepEqual(r.traversalOrder, ["root:0", "a:0", "c:0", "b:0"]);
});
