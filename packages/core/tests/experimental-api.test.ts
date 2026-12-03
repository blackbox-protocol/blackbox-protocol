// SPDX-License-Identifier: Apache-2.0
// OVERNIGHT-4 (Owner-delegated decision D3): the trust list, the network map and the sessions are an EXPERIMENTAL public API,
// reachable as "@blackbox/core/experimental" and documented in API-STABILITY.md. The behaviour itself is covered in
// registry-topology-session.test.ts; these tests cover the public entry: what it exports, that it is the same code as the internal
// namespace, that the stable entry does not carry it, and one end-to-end use through the package name.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import * as experimental from "@blackbox/core/experimental";
import * as internal from "../src/internal.ts";
import * as stable from "../src/index.ts";

const EXPECTED_VALUES = [
  "EXPERIMENTAL_API_VERSION", "TOPOLOGY_FAILURE_CODES", "TOPOLOGY_MODULE_VERSION", "TrustAnchorRegistryError", "VERIFICATION_SESSION_STATES",
  "assertResolvedTopology", "buildTrustAnchorRegistry", "buildVerificationSession", "finalizeVerificationSession", "isAuthorityValid",
  "listBundleVersions", "lookupBundle", "resolveAuthority", "resolveAuthorityLineage", "sortAuthorityNodes", "sortLineageEdges", "topologyKeyId",
  "validateTopology",
];

test("experimental entry: exports exactly the documented names", () => {
  assert.deepEqual(Object.keys(experimental).sort(), [...EXPECTED_VALUES].sort());
  assert.equal(experimental.EXPERIMENTAL_API_VERSION, "0.1-experimental-1");
});

test("experimental entry: the functions are the same code as the internal namespace", () => {
  for (const k of EXPECTED_VALUES.filter((n) => n !== "EXPERIMENTAL_API_VERSION")) {
    assert.equal((experimental as Record<string, unknown>)[k], (internal as Record<string, unknown>)[k], k);
  }
});

test("stable entry: the experimental names are not part of it", () => {
  for (const k of EXPECTED_VALUES) assert.equal(k in stable, false, k + " must not be exported by the stable index");
});

test("package.json: ./experimental is exported, ./internal is not", () => {
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(pkg.exports["./experimental"], "./src/experimental.ts");
  assert.equal(Object.keys(pkg.exports).some((k) => k.includes("internal")), false);
});

test("experimental entry: a trust list, a network map and a session work together through the package name", () => {
  const publicKeysByKeyId = new Map([["root:0", new Uint8Array(32)]]);
  const bundle = { bundleVersion: 1, authorizedIssuers: [{ issuerId: "root", keyVersion: 0 }], publicKeysByKeyId, revokedKeyIds: new Set<string>() };
  const nodes = [{ issuerId: "root", keyVersion: 0, publicKeyHex: "00".repeat(32), bundleVersion: 1, status: "ACTIVE" as const }];
  const reg = experimental.buildTrustAnchorRegistry([{ bundle, nodes, edges: [], rootIssuerId: "root", rootKeyVersion: 0 }]);
  assert.deepEqual(experimental.listBundleVersions(reg), [1]);
  assert.equal(experimental.isAuthorityValid(reg, 1, { issuerId: "root", keyVersion: 0 }), true);
  const lineage = experimental.resolveAuthorityLineage({ bundleVersion: 1, rootIssuerId: "root", rootKeyVersion: 0, nodes, edges: [] });
  assert.equal(lineage.outcome, "RESOLVED");
  assert.deepEqual(experimental.VERIFICATION_SESSION_STATES.length > 0, true);
});
