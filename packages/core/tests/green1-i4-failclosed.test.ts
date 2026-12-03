// SPDX-License-Identifier: Apache-2.0
// GREEN-1 item 4: two fail-closed behaviours of the trust list and the network map.
// (1) An edge whose bundleVersion differs from the bundle being resolved fails the resolution with BUNDLE_VERSION_MISMATCH,
//     reported at the edge's child key id, exactly as a node with a wrong bundleVersion does; it is not ignored.
// (2) The key bytes the registry hands out (get, values, entries, forEach, iteration) are copies: a holder that writes into them
//     changes only its own copy, never the bytes the registry holds.
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  assertResolvedTopology,
  buildTrustAnchorRegistry,
  isAuthorityValid,
  lookupBundle,
  resolveAuthorityLineage,
  validateTopology,
} from "@blackbox/core/experimental";
import type { AuthorityLineageEdge, IssuerAuthorityNode, RegistryEntry } from "@blackbox/core/experimental";
import type { TrustAnchorBundle } from "@blackbox/core";

const node = (issuerId: string, bundleVersion = 1): IssuerAuthorityNode =>
  ({ issuerId, keyVersion: 0, publicKeyHex: "00".repeat(32), bundleVersion, status: "ACTIVE" });
const edge = (p: string, c: string, bundleVersion = 1): AuthorityLineageEdge =>
  ({ parentIssuerId: p, parentKeyVersion: 0, childIssuerId: c, childKeyVersion: 0, bundleVersion });
const resolve = (edges: AuthorityLineageEdge[]) =>
  resolveAuthorityLineage({ bundleVersion: 1, rootIssuerId: "root", rootKeyVersion: 0, nodes: [node("root"), node("a"), node("b")], edges });

test("G1-I4-1 edges of the resolved bundle version: RESOLVED (control)", () => {
  const r = resolve([edge("root", "a"), edge("a", "b")]);
  assert.equal(r.outcome, "RESOLVED");
  assert.deepEqual(r.failureCodes, []);
});

test("G1-I4-2 one edge with another bundleVersion: FAILED with BUNDLE_VERSION_MISMATCH at the edge's child, nothing short-circuits", () => {
  for (const bad of [99, 0, 2]) {
    const r = resolve([edge("root", "a"), edge("a", "b", bad)]);
    assert.equal(r.outcome, "FAILED", `edge bundleVersion ${bad}`);
    assert.deepEqual(r.failureCodes, ["BUNDLE_VERSION_MISMATCH"]);
    assert.deepEqual(r.failures, [{ code: "BUNDLE_VERSION_MISMATCH", observedAtKeyId: "b:0" }]);
    assert.deepEqual(r.traversalOrder, ["root:0", "a:0", "b:0"], "the walk still visits every node");
  }
  const two = resolve([edge("root", "a", 7), edge("a", "b", 8)]);
  // Canonical edge order sorts by parent issuer first: "a" > "b" comes before "root" > "a".
  assert.deepEqual(two.failures.map((f) => f.observedAtKeyId), ["b:0", "a:0"], "every mismatching edge is reported, in canonical edge order");
  assert.throws(() => assertResolvedTopology({ bundleVersion: 1, rootIssuerId: "root", rootKeyVersion: 0, nodes: [node("root"), node("a")], edges: [edge("root", "a", 3)] }),
    /BUNDLE_VERSION_MISMATCH/);
});

test("G1-I4-3 node and edge mismatches together: node failures first, then edge failures, codes once", () => {
  const r = resolveAuthorityLineage({ bundleVersion: 1, rootIssuerId: "root", rootKeyVersion: 0,
    nodes: [node("root"), node("a", 5)], edges: [edge("root", "a", 6)] });
  assert.deepEqual(r.failures, [
    { code: "BUNDLE_VERSION_MISMATCH", observedAtKeyId: "a:0" },
    { code: "BUNDLE_VERSION_MISMATCH", observedAtKeyId: "a:0" },
  ]);
  assert.deepEqual(r.failureCodes, ["BUNDLE_VERSION_MISMATCH"]);
});

const bundle = (): TrustAnchorBundle => ({
  bundleVersion: 1, authorizedIssuers: [{ issuerId: "root", keyVersion: 0 }],
  publicKeysByKeyId: new Map([["root:0", Uint8Array.from([1, 2, 3, 4])], ["a:0", Uint8Array.from([5, 6, 7, 8])]]), revokedKeyIds: new Set<string>(),
});
const entry = (edges: AuthorityLineageEdge[]): RegistryEntry =>
  ({ bundle: bundle(), nodes: [node("root"), node("a")], edges, rootIssuerId: "root", rootKeyVersion: 0 });

test("G1-I4-4 registry: a stored edge with another bundleVersion makes validateTopology FAILED and isAuthorityValid false for every key", () => {
  const good = buildTrustAnchorRegistry([entry([edge("root", "a")])]);
  assert.equal(isAuthorityValid(good, 1, { issuerId: "a", keyVersion: 0 }), true, "control");
  const reg = buildTrustAnchorRegistry([entry([edge("root", "a", 99)])]);
  assert.equal(validateTopology(reg, 1).outcome, "FAILED");
  assert.equal(isAuthorityValid(reg, 1, { issuerId: "root", keyVersion: 0 }), false);
  assert.equal(isAuthorityValid(reg, 1, { issuerId: "a", keyVersion: 0 }), false);
});

test("G1-I4-5 registry key bytes: a write into bytes handed out by get, values, entries, forEach or iteration does not reach the registry", () => {
  const reg = buildTrustAnchorRegistry([entry([edge("root", "a")])]);
  const keys = () => lookupBundle(reg, 1)!.bundle.publicKeysByKeyId!;
  const want = [1, 2, 3, 4];
  assert.deepEqual([...keys().get("root:0")!], want, "control: the bytes read back");

  keys().get("root:0")![0] = 9;
  assert.deepEqual([...keys().get("root:0")!], want, "after a write through get");
  for (const v of keys().values()) v.fill(0);
  assert.deepEqual([...keys().get("root:0")!], want, "after a write through values");
  for (const [, v] of keys().entries()) v[1] = 0;
  assert.deepEqual([...keys().get("root:0")!], want, "after a write through entries");
  keys().forEach((v) => { v[2] = 0; });
  assert.deepEqual([...keys().get("root:0")!], want, "after a write through forEach");
  for (const [, v] of keys()) v[3] = 0;
  assert.deepEqual([...keys().get("root:0")!], want, "after a write through iteration");
  const spread = new Map(keys()); spread.get("root:0")!.fill(7);
  assert.deepEqual([...keys().get("root:0")!], want, "after a write through a copied Map");
  assert.deepEqual([...keys().get("a:0")!], [5, 6, 7, 8], "the other key is untouched");
  assert.equal(keys().get("missing:0"), undefined);
  assert.equal(keys().size, 2);
  assert.throws(() => (keys() as Map<string, Uint8Array>).set("x:0", new Uint8Array(1)), TypeError);
});

test("G1-I4-6 registry key bytes: two reads give equal bytes in different buffers", () => {
  const reg = buildTrustAnchorRegistry([entry([edge("root", "a")])]);
  const k = lookupBundle(reg, 1)!.bundle.publicKeysByKeyId!;
  const x = k.get("root:0")!, y = k.get("root:0")!;
  assert.deepEqual(x, y);
  assert.notEqual(x.buffer, y.buffer);
});
