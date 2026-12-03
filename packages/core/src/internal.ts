// SPDX-License-Identifier: Apache-2.0
//
// Internal namespace — NOT part of the v0.1 public API.
//
// These exports are session-management, persistence, topology, registry, and
// operational-runtime wrappers built on top of the public primitives in
// "./index.ts". They are visible as source for inspection, but are NOT
// exported through the package's subpath exports map in v0.1 — consumers
// installing "@blackbox/core" cannot reach this file via any public import.

// --- Transcript builder ------------------------------------------------------
export type { VerificationTranscript } from "./transcript.ts";
export {
  buildVerificationTranscript,
  serializeTranscriptDeterministically,
} from "./transcript-builder.ts";
export type { BuildVerificationTranscriptInput } from "./transcript-builder.ts";

// --- Orchestration session ---------------------------------------------------
export {
  VERIFICATION_SESSION_STATES,
  buildVerificationSession,
  finalizeVerificationSession,
  sessionAuthorityBasis,
  AuthorityBasisError,
  requireAuthorityBasis,
} from "./orchestration.ts";
export type {
  SessionAuthorityBasis,
  VerificationSession,
  VerificationSessionState,
  VerificationSessionTranscript,
  BuildVerificationSessionInput,
  LineageResolutionRecord,
} from "./orchestration.ts";

// --- Persistence contracts ---------------------------------------------------
export type {
  PersistedTranscriptEnvelope,
  PersistedVerificationRecord,
  VerificationReplayRecord,
} from "./persistence-contract.ts";

// --- External-verifier execution contract ------------------------------------
export { runExternalVerificationContract } from "./external-verifier.ts";
export type {
  ExternalVerificationRequest,
  ExternalVerificationResponse,
} from "./external-verifier.ts";

// --- Identity binding (GREEN-10 Item 1) --------------------------------------
export { IdentityBindingError, bindRequestBundleVersion, bindRequestIdentity, isWellFormedKeyId, sameKeyId } from "./identity-binding.ts";
// GREEN-11 Item 1 (G10-C): read-once helpers.
export { copyBytesOnce, readKeyIdOnce, snapshotAdjudicationInput, snapshotTrustAnchorBundle, snapshotVerificationContext } from "./identity-binding.ts";
export type { IdentityBindingCode, IdentityBindingField } from "./identity-binding.ts";

// --- Topology + authority-lineage resolver -----------------------------------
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

// --- Trust-anchor registry ---------------------------------------------------
export {
  TrustAnchorRegistryError,
  buildTrustAnchorRegistry,
  isAuthorityValid,
  listBundleVersions,
  lookupBundle,
  registryRevocationState,
  resolveAuthority,
  resolveSignerLineage,
  SIGNER_LINEAGE_FAILURE_CODES,
  validateTopology,
} from "./trust-anchor-registry.ts";
export type {
  RegistryEntry,
  RegistryRevocationState,
  SignerLineageFailureCode,
  SignerLineageResult,
  TrustAnchorRegistry,
} from "./trust-anchor-registry.ts";

// --- Operational verifier runtime --------------------------------------------
export {
  VERIFICATION_EXECUTION_STATES,
  buildOperationalVerificationTranscript,
  executeReplayAwareVerification,
  runOperationalVerification,
} from "./operational-verifier.ts";
export type {
  OperationalVerificationRequest,
  OperationalVerificationResponse,
  VerificationExecutionState,
} from "./operational-verifier.ts";

// --- S8-28 (a): the permissive protected-header builder (can emit a legacy shape; not part of the public API) ----------
// API manifest 4bf5cd8: the per-axis evaluators are INTERNAL (removed from the public index); the private referee's C7
// stages K07-K11 and core/gate tests reach them here.
export { evaluateCryptographicAxis, evaluateSemanticAxis, evaluateAuthorizationAxis, evaluateTemporalAxis, evaluateRevocationAxis } from "./verifier.ts";
export { buildProtectedHeadersBytesPermissive } from "./cose.ts";

// --- S8-28 step 5: the legacy issuance entry (stream ID optional; not part of the public API; callers listed in
// ../LEGACY-ISSUANCE-CALLERS.md) ---------------------------------------------------------------------------------------
export * as legacyIssuance from "./legacy-issuance.ts";
