// SPDX-License-Identifier: Apache-2.0
//
// EXPERIMENTAL public API: trust-anchor registry (trust list), authority topology (network map) and verification sessions.
//
// Import path: "@blackbox/core/experimental". These names are public and tested, but they are NOT part of the stable v0.1 surface in
// "./index.ts": their shapes, error codes and defaults may change in any release without a major-version change. See API-STABILITY.md.
// Behaviour in this version: the registry copies and seals what it is given (entries are frozen, maps and sets are read-only), a session
// refuses a transcript whose composite result contradicts its axes, and sessions are frozen.

// --- Verification session -----------------------------------------------------
export {
  VERIFICATION_SESSION_STATES,
  buildVerificationSession,
  finalizeVerificationSession,
} from "./orchestration.ts";
export type {
  VerificationSession,
  VerificationSessionState,
  VerificationSessionTranscript,
  BuildVerificationSessionInput,
  LineageResolutionRecord,
} from "./orchestration.ts";
export type { VerificationTranscript } from "./transcript.ts";

// --- Topology and authority-lineage resolver (network map) --------------------
export {
  TOPOLOGY_FAILURE_CODES,
  TOPOLOGY_MODULE_VERSION,
  assertResolvedTopology,
  resolveAuthorityLineage,
  sortAuthorityNodes,
  sortLineageEdges,
  topologyKeyId,
} from "./topology.ts";
export type {
  AuthorityLineageEdge,
  IssuerAuthorityNode,
  LineageResolutionFailure,
  ResolveAuthorityLineageInput,
  TopologyFailureCode,
  TopologyResolutionResult,
} from "./topology.ts";

// --- Trust-anchor registry (trust list) ---------------------------------------
export {
  TrustAnchorRegistryError,
  buildTrustAnchorRegistry,
  isAuthorityValid,
  listBundleVersions,
  lookupBundle,
  resolveAuthority,
  validateTopology,
} from "./trust-anchor-registry.ts";
export type {
  RegistryEntry,
  TrustAnchorRegistry,
} from "./trust-anchor-registry.ts";

/** Marker for tools and tests: everything exported from this file is experimental. */
export const EXPERIMENTAL_API_VERSION = "0.1-experimental-1" as const;
