// SPDX-License-Identifier: Apache-2.0
// Deterministic trust-anchor distribution topology + authorization
// lineage resolution.
//
// This module is the canonical local trust-topology surface for the substrate.
// It defines the immutable graph structures + deterministic resolution
// runtime that the verifier substrate uses to validate authority lineage
// for an attestation against a version-pinned trust-anchor bundle.
//
// Doctrinal posture:
// - LOCAL ONLY — no networking, no fetch, no WebSocket, no sockets.
// - DETERMINISTIC — identical inputs produce byte-identical outputs.
// - ACYCLIC — cyclic lineages MUST be rejected with LINEAGE_CYCLE_DETECTED.
// - VERSION-PINNED — every node + edge carries the bundleVersion; mismatches
//   against the resolver's bundleVersion fail with BUNDLE_VERSION_MISMATCH.
// - REPLAY-SAFE — no Date.now, no Math.random, no crypto.randomUUID,
//   no setTimeout, no setInterval, no queueMicrotask.
// - NO RUNTIME NEGOTIATION — no fallback bundles, no dynamic discovery,
//   no federation, no multi-root selection.
//
// TrustAnchorBundle is the canonical version-pinned bundle surface defined
// at ./types.ts. It is re-exported here so the topology module is the canonical
// import site for trust-anchor surfaces consumed by orchestration.

import { serializeKeyId } from "./types.ts";
import type { KeyId, TrustAnchorBundle } from "./types.ts";
import { isVersionInRange } from "./version-range.ts";

export type { TrustAnchorBundle } from "./types.ts";

/**
 * A single issuer authority node in a trust-anchor topology graph.
 *
 * Each node carries the bundleVersion it belongs to; resolvers verify
 * that every node in a traversal matches the resolver's bundleVersion.
 *
 * status enumerates the node's current lineage posture:
 * - ACTIVE: usable as a hop in lineage resolution.
 * - REVOKED: present in the bundle, but traversal through this node fails.
 */
export interface IssuerAuthorityNode {
  readonly issuerId: string;
  readonly keyVersion: number;
  readonly publicKeyHex: string;
  readonly bundleVersion: number;
  readonly status: "ACTIVE" | "REVOKED";
}

/**
 * Directed parent-of edge: `parent` is the lineage-superior of `child`.
 * Roots have no inbound edges; the resolver walks downward from root.
 */
export interface AuthorityLineageEdge {
  readonly parentIssuerId: string;
  readonly parentKeyVersion: number;
  readonly childIssuerId: string;
  readonly childKeyVersion: number;
  readonly bundleVersion: number;
}

/**
 * Canonical topology resolution failure code.
 *
 * Ordered for stable axis-style emission. Resolvers MUST emit failure codes
 * in canonical insertion order; resolvers MUST NOT short-circuit a
 * resolution traversal.
 */
export const TOPOLOGY_FAILURE_CODES = [
  "ROOT_NOT_FOUND",
  "BUNDLE_VERSION_MISMATCH",
  "REVOKED_HOP",
  "PARENT_NOT_FOUND",
  "CHILD_NOT_FOUND",
  "LINEAGE_CYCLE_DETECTED",
  "ORPHAN_NODE",
  // GREEN-6: a key id described by two DIFFERENT records (e.g. REVOKED and ACTIVE) is ambiguous and fails closed; a record with a
  // missing/invalid id or an unknown status is never usable. Both are appended so the earlier codes keep their order.
  "AMBIGUOUS_NODE",
  "MALFORMED_NODE",
] as const;

export type TopologyFailureCode = typeof TOPOLOGY_FAILURE_CODES[number];

export interface LineageResolutionFailure {
  readonly code: TopologyFailureCode;
  readonly observedAtKeyId: string;
}

/**
 * Result of running resolveAuthorityLineage over an immutable topology graph.
 *
 * RESOLVED: every reachable node from rootKeyId validates; traversalOrder
 * lists every reached node in canonical visit order.
 *
 * FAILED: at least one failure occurred. failures lists every failure
 * encountered during traversal in canonical visit order. failureCodes is
 * the deduplicated, axis-ordered code stream extracted from failures.
 */
export interface TopologyResolutionResult {
  readonly resolutionVersion: 1;
  readonly outcome: "RESOLVED" | "FAILED";
  readonly bundleVersion: number;
  readonly rootKeyId: string;
  readonly traversalOrder: readonly string[];
  readonly resolvedNodeCount: number;
  readonly failures: readonly LineageResolutionFailure[];
  readonly failureCodes: readonly TopologyFailureCode[];
}

export interface ResolveAuthorityLineageInput {
  readonly bundleVersion: number;
  readonly rootIssuerId: string;
  readonly rootKeyVersion: number;
  readonly nodes: readonly IssuerAuthorityNode[];
  readonly edges: readonly AuthorityLineageEdge[];
}

/**
 * Canonical edge comparator — sorts edges by parent then child for
 * stable adjacency ordering. Pure derivation; no clock, no randomness.
 */
function compareEdges(a: AuthorityLineageEdge, b: AuthorityLineageEdge): number {
  if (a.parentIssuerId !== b.parentIssuerId) {
    return a.parentIssuerId < b.parentIssuerId ? -1 : 1;
  }
  if (a.parentKeyVersion !== b.parentKeyVersion) {
    return a.parentKeyVersion - b.parentKeyVersion;
  }
  if (a.childIssuerId !== b.childIssuerId) {
    return a.childIssuerId < b.childIssuerId ? -1 : 1;
  }
  if (a.childKeyVersion !== b.childKeyVersion) {
    return a.childKeyVersion - b.childKeyVersion;
  }
  return a.bundleVersion - b.bundleVersion;
}

// A total order: ties on the key id are broken by content (REVOKED before ACTIVE, then key material, then bundle version), so the
// sorted list and everything derived from it never depend on the order of the input array (GREEN-6, same-key defect).
const STATUS_RANK: Readonly<Record<string, number>> = { REVOKED: 0, ACTIVE: 1 };

function compareNodes(a: IssuerAuthorityNode, b: IssuerAuthorityNode): number {
  if (a.issuerId !== b.issuerId) {
    return a.issuerId < b.issuerId ? -1 : 1;
  }
  if (a.keyVersion !== b.keyVersion) return a.keyVersion - b.keyVersion;
  const ra = STATUS_RANK[a.status] ?? 2;
  const rb = STATUS_RANK[b.status] ?? 2;
  if (ra !== rb) return ra - rb;
  if (a.publicKeyHex !== b.publicKeyHex) return a.publicKeyHex < b.publicKeyHex ? -1 : 1;
  return a.bundleVersion - b.bundleVersion;
}

/** True only for a record with a non-empty string issuer id, a non-negative integer key version, a known status and the data fields. */
export function isWellFormedAuthorityNode(n: unknown): n is IssuerAuthorityNode {
  if (typeof n !== "object" || n === null) return false;
  const o = n as Record<string, unknown>;
  return typeof o["issuerId"] === "string" && o["issuerId"].length > 0
    && isVersionInRange(o["keyVersion"]) // GREEN-12 Item 4: the shared domain (before: no upper bound)
    && (o["status"] === "ACTIVE" || o["status"] === "REVOKED")
    && typeof o["publicKeyHex"] === "string" && typeof o["bundleVersion"] === "number";
}

/** True when two records describe the key identically (the five interface fields; extra fields such as timestamps are not evidence). */
export function sameAuthorityRecord(a: IssuerAuthorityNode, b: IssuerAuthorityNode): boolean {
  return compareNodes(a, b) === 0;
}

function describeMalformed(n: unknown): string {
  try {
    const s = JSON.stringify(n);
    return ("malformed:" + (s === undefined ? String(n) : s)).slice(0, 160);
  } catch {
    return "malformed:unserializable";
  }
}

export function sortLineageEdges(
  edges: readonly AuthorityLineageEdge[],
): readonly AuthorityLineageEdge[] {
  return [...edges].sort(compareEdges);
}

export function sortAuthorityNodes(
  nodes: readonly IssuerAuthorityNode[],
): readonly IssuerAuthorityNode[] {
  return [...nodes].sort(compareNodes);
}

function keyIdString(issuerId: string, keyVersion: number): string {
  return serializeKeyId({ issuerId, keyVersion } as KeyId);
}

/**
 * Resolves a trust-anchor topology graph from `rootKeyId` downward via
 * deterministic DFS over sorted edges. Visits every reachable node exactly
 * once. Emits failures for every defect detected; does not short-circuit.
 *
 * Resolution semantics:
 * 1. The root node MUST exist in `nodes`.
 * 2. Every node in `nodes` and every edge in `edges` MUST have bundleVersion === input.bundleVersion
 *    (an edge mismatch is reported at the edge's child key id).
 * 3. Every node reachable from root MUST have status === "ACTIVE".
 * 4. Every edge MUST reference existing parent + child nodes.
 * 5. The graph reachable from root MUST be acyclic.
 * 6. Every node in `nodes` MUST be reachable from root (no orphans).
 *
 * Failure codes are emitted in canonical TOPOLOGY_FAILURE_CODES order;
 * within a code, the originating nodes are emitted in canonical sort order.
 */
export function resolveAuthorityLineage(
  input: ResolveAuthorityLineageInput,
): TopologyResolutionResult {
  const rootKeyId = keyIdString(input.rootIssuerId, input.rootKeyVersion);
  const failures: Array<LineageResolutionFailure> = [];

  // Records with a missing/invalid id or an unknown status are never usable (MALFORMED_NODE). Well-formed records are sorted into a
  // total order; identical duplicates collapse; a key id described by two DIFFERENT records is ambiguous (AMBIGUOUS_NODE) and its
  // canonical record is the most restrictive one (REVOKED sorts first), so the result never depends on input order.
  const malformedNodes: string[] = [];
  const wellFormed: IssuerAuthorityNode[] = [];
  for (const n of input.nodes as readonly unknown[]) {
    if (isWellFormedAuthorityNode(n)) wellFormed.push(n);
    else malformedNodes.push(describeMalformed(n));
  }
  malformedNodes.sort();
  const distinctNodes: IssuerAuthorityNode[] = [];
  for (const n of sortAuthorityNodes(wellFormed)) {
    const last = distinctNodes[distinctNodes.length - 1];
    if (last === undefined || !sameAuthorityRecord(last, n)) distinctNodes.push(n);
  }
  const nodeByKeyId = new Map<string, IssuerAuthorityNode>();
  const ambiguousKeyIds: string[] = [];
  for (const node of distinctNodes) {
    const k = keyIdString(node.issuerId, node.keyVersion);
    if (nodeByKeyId.has(k)) {
      if (!ambiguousKeyIds.includes(k)) ambiguousKeyIds.push(k);
    } else {
      nodeByKeyId.set(k, node);
    }
  }

  // 2. Bundle-version mismatch detection over ALL distinct records (in canonical order).
  for (const node of distinctNodes) {
    if (node.bundleVersion !== input.bundleVersion) {
      failures.push({
        code: "BUNDLE_VERSION_MISMATCH",
        observedAtKeyId: keyIdString(node.issuerId, node.keyVersion),
      });
    }
  }

  // 2b. Bundle-version mismatch detection over ALL edges (in canonical edge order), reported at the edge's child key id.
  // Fail closed: an edge from another bundle version is never used silently.
  const sortedEdges = sortLineageEdges(input.edges);
  for (const edge of sortedEdges) {
    if (edge.bundleVersion !== input.bundleVersion) {
      failures.push({
        code: "BUNDLE_VERSION_MISMATCH",
        observedAtKeyId: keyIdString(edge.childIssuerId, edge.childKeyVersion),
      });
    }
  }

  // 2c. Ambiguous and malformed node records (canonical order). Fail closed: neither is ever used as an authority.
  for (const m of malformedNodes) failures.push({ code: "MALFORMED_NODE", observedAtKeyId: m });
  for (const k of ambiguousKeyIds) failures.push({ code: "AMBIGUOUS_NODE", observedAtKeyId: k });

  // 4. Edge endpoint validation over ALL edges (in canonical order).
  for (const edge of sortedEdges) {
    const childId = keyIdString(edge.childIssuerId, edge.childKeyVersion);
    const parentId = keyIdString(edge.parentIssuerId, edge.parentKeyVersion);
    if (!nodeByKeyId.has(parentId)) {
      failures.push({ code: "PARENT_NOT_FOUND", observedAtKeyId: parentId });
    }
    if (!nodeByKeyId.has(childId)) {
      failures.push({ code: "CHILD_NOT_FOUND", observedAtKeyId: childId });
    }
  }

  // 1. Root existence.
  const rootNode = nodeByKeyId.get(rootKeyId);
  if (rootNode === undefined) {
    failures.push({ code: "ROOT_NOT_FOUND", observedAtKeyId: rootKeyId });
    return buildResult(input, rootKeyId, [], 0, failures);
  }

  // Build adjacency: parent → sorted list of children.
  const adjacency = new Map<string, Array<string>>();
  for (const edge of sortedEdges) {
    const parentId = keyIdString(edge.parentIssuerId, edge.parentKeyVersion);
    const childId = keyIdString(edge.childIssuerId, edge.childKeyVersion);
    let bucket = adjacency.get(parentId);
    if (bucket === undefined) {
      bucket = [];
      adjacency.set(parentId, bucket);
    }
    bucket.push(childId);
  }

  // 5. Acyclic DFS from root. Visit each node at most once; cycles emit
  // LINEAGE_CYCLE_DETECTED at the offending back-edge target.
  const visited = new Set<string>();
  const inStack = new Set<string>();
  const traversalOrder: Array<string> = [];

  const visit = (keyId: string): void => {
    if (inStack.has(keyId)) {
      failures.push({ code: "LINEAGE_CYCLE_DETECTED", observedAtKeyId: keyId });
      return;
    }
    if (visited.has(keyId)) return;
    inStack.add(keyId);
    visited.add(keyId);
    traversalOrder.push(keyId);

    // 3. Revoked-hop detection at visit time.
    const node = nodeByKeyId.get(keyId);
    if (node !== undefined && node.status === "REVOKED") {
      failures.push({ code: "REVOKED_HOP", observedAtKeyId: keyId });
    }

    const children = adjacency.get(keyId) ?? [];
    for (const child of children) {
      visit(child);
    }
    inStack.delete(keyId);
  };

  visit(rootKeyId);

  // 6. Orphan detection — any node in nodes[] that wasn't visited.
  for (const node of nodeByKeyId.values()) {
    const keyId = keyIdString(node.issuerId, node.keyVersion);
    if (!visited.has(keyId)) {
      failures.push({ code: "ORPHAN_NODE", observedAtKeyId: keyId });
    }
  }

  return buildResult(input, rootKeyId, traversalOrder, visited.size, failures);
}

function buildResult(
  input: ResolveAuthorityLineageInput,
  rootKeyId: string,
  traversalOrder: ReadonlyArray<string>,
  resolvedNodeCount: number,
  failures: ReadonlyArray<LineageResolutionFailure>,
): TopologyResolutionResult {
  const codes = dedupeFailureCodes(failures);
  const outcome: "RESOLVED" | "FAILED" = failures.length === 0 ? "RESOLVED" : "FAILED";
  return {
    resolutionVersion: 1,
    outcome,
    bundleVersion: input.bundleVersion,
    rootKeyId,
    traversalOrder,
    resolvedNodeCount,
    failures,
    failureCodes: codes,
  };
}

function dedupeFailureCodes(
  failures: ReadonlyArray<LineageResolutionFailure>,
): ReadonlyArray<TopologyFailureCode> {
  // Canonical ordering: emit codes in TOPOLOGY_FAILURE_CODES order, including
  // a code at most once even when multiple nodes failed under that code.
  // This is the codes-only stream consumed by orchestration / persistence.
  const seen = new Set<TopologyFailureCode>();
  for (const f of failures) seen.add(f.code);
  const out: Array<TopologyFailureCode> = [];
  for (const code of TOPOLOGY_FAILURE_CODES) {
    if (seen.has(code)) out.push(code);
  }
  return out;
}

/**
 * Asserts that a topology (nodes + edges + root) yields a RESOLVED result
 * under the given bundleVersion. Returns the resolution result on success;
 * throws on FAILED outcome. Pure derivation over resolveAuthorityLineage.
 */
export function assertResolvedTopology(
  input: ResolveAuthorityLineageInput,
): TopologyResolutionResult {
  const result = resolveAuthorityLineage(input);
  if (result.outcome !== "RESOLVED") {
    throw new Error(
      `assertResolvedTopology: topology FAILED with codes [${result.failureCodes.join(",")}]`,
    );
  }
  return result;
}

/**
 * Pure utility for callers (orchestration, external-verifier) that need the
 * canonical KeyId string projection without re-importing serializeKeyId.
 */
export function topologyKeyId(issuerId: string, keyVersion: number): string {
  return keyIdString(issuerId, keyVersion);
}

// Re-import surface check — ensures TrustAnchorBundle is reachable from this
// module without redefining it. Consumers that only need topology types
// should import from this module exclusively.
export const TOPOLOGY_MODULE_VERSION = 1 as const;

// Compile-time anchor — surfaces the bundle type symbol so tsc verifies
// the re-export path at type-check time. No runtime effect.
type _BundleSurface = TrustAnchorBundle;
const _BUNDLE_SURFACE_PIN: 1 = 1;
void _BUNDLE_SURFACE_PIN;
type _BundleSurfacePin = _BundleSurface extends { readonly bundleVersion: number }
  ? true
  : never;
const _BUNDLE_SURFACE_PIN_OK: _BundleSurfacePin = true;
void _BUNDLE_SURFACE_PIN_OK;
