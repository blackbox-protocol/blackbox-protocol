// SPDX-License-Identifier: Apache-2.0
// Operational verifier orchestration runtime.
//
// Composes the full attestation stack into a single deterministic,
// local, pure-function execution pipeline that runs replay-aware verification
// end-to-end:
//
//   primitives (Ed25519 / SHA-256 / Deterministic CBOR / COSE_Sign1)
//   transcript symmetry (canonical verification transcript)
//   orchestration (verification session lifecycle)
//   lineage topology (trust-anchor registry + lineage resolution)
//   replay adjudication (deterministic replay state classification)
//
// Strict scope:
// - LOCAL ONLY — no networking, no fetch, no WebSocket, no sockets.
// - DETERMINISTIC — no Date.now, no Math.random, no crypto.randomUUID,
//   no setTimeout, no setInterval, no queueMicrotask.
// - NO PERSISTENCE — caller supplies all state; runtime emits all state.
// - NO MUTABLE GLOBAL STATE.
// - NO FEDERATION — single registry / single bundle per execution.
// - NO RUNTIME NEGOTIATION — no fallback, no dynamic discovery.

import {
  adjudicateReplayAttempt,
} from "./replay-adjudication.ts";
import type {
  AdjudicateReplayAttemptInput,
  ReplayAdjudicationResult,
} from "./replay-adjudication.ts";
import type { OperationalReplayVerdict } from "./adjudication-contracts.ts";
import {
  buildVerificationSession,
  finalizeVerificationSession,
} from "./orchestration.ts";
import type {
  BuildVerificationSessionInput,
  LineageResolutionRecord,
  VerificationSession,
} from "./orchestration.ts";
import {
  buildVerificationTranscript,
  serializeTranscriptDeterministically,
} from "./transcript-builder.ts";
import type { VerificationTranscript } from "./transcript.ts";
import type { TopologyResolutionResult } from "./topology.ts";
import { validateTopology } from "./trust-anchor-registry.ts";
import type { TrustAnchorRegistry } from "./trust-anchor-registry.ts";
import type {
  KeyId,
  TrustAnchorBundle,
  VerificationContext,
  VerificationResult,
} from "./types.ts";
import { verifyAttestation } from "./verifier.ts";
import {
  bindRequestBundleVersion, bindRequestIdentity, copyBytesOnce, snapshotCounterMap, snapshotObservationSet, snapshotRegistryEntry,
  snapshotTrustAnchorBundle, snapshotVerificationContext,
} from "./identity-binding.ts";

export const VERIFICATION_EXECUTION_STATES = [
  "INITIALIZED",
  "VERIFIED",
  "ADJUDICATED",
  "FINALIZED",
  "FAILED",
] as const;

export type VerificationExecutionState = typeof VERIFICATION_EXECUTION_STATES[number];

export interface OperationalVerificationRequest {
  readonly requestVersion: 1;
  readonly attestationBytes: Uint8Array;
  readonly signerKeyId: KeyId;
  readonly trustAnchorBundle: TrustAnchorBundle;
  readonly verificationContext?: VerificationContext;
  readonly trustAnchorVersion: string;
  readonly issuerId: string;
  readonly keyVersion: number;
  readonly registry: TrustAnchorRegistry;
  readonly bundleVersion: number;
  readonly nonceHex: string;
  readonly counter: bigint;
  readonly pastObservations?: ReadonlySet<string>;
  readonly lastSeenCounterByKeyId?: ReadonlyMap<string, bigint>;
}

export interface OperationalVerificationResponse {
  readonly responseVersion: 1;
  readonly executionState: VerificationExecutionState;
  readonly stateTransitions: readonly VerificationExecutionState[];
  readonly verificationResult: VerificationResult;
  readonly transcript: VerificationTranscript;
  readonly session: VerificationSession;
  readonly adjudication: ReplayAdjudicationResult;
  readonly serializedTranscriptHex: string;
  readonly operationalVerdict: OperationalReplayVerdict;
}

const HEX_LOOKUP = "0123456789abcdef";
function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (b === undefined) {
      throw new Error("Unexpected undefined byte during hex encoding");
    }
    out += HEX_LOOKUP[(b >> 4) & 0x0f];
    out += HEX_LOOKUP[b & 0x0f];
  }
  return out;
}

function projectTopologyToLineage(r: TopologyResolutionResult): LineageResolutionRecord {
  return {
    resolutionVersion: 1,
    outcome: r.outcome,
    bundleVersion: r.bundleVersion,
    rootKeyId: r.rootKeyId,
    traversalOrder: [...r.traversalOrder],
    resolvedNodeCount: r.resolvedNodeCount,
    failureCodes: [...r.failureCodes],
  };
}

/**
 * Pure derivation — builds the canonical verification transcript from the
 * inputs needed to compose an operational verification. This is the same
 * transcript surface that orchestration + topology consume; this layer does
 * not mutate the transcript shape. Exposed for callers that need the
 * transcript without running the full operational pipeline.
 */
export function buildOperationalVerificationTranscript(input: {
  readonly attestationBytes: Uint8Array;
  readonly trustAnchorVersion: string;
  readonly issuerId: string;
  readonly keyVersion: number;
  readonly verificationResult: VerificationResult;
}): VerificationTranscript {
  return buildVerificationTranscript({
    attestationBytes: input.attestationBytes,
    trustAnchorVersion: input.trustAnchorVersion,
    issuerId: input.issuerId,
    keyVersion: input.keyVersion,
    verificationResult: input.verificationResult,
  });
}

/**
 * Operational verification entry point.
 *
 * Composes verify → transcript → topology → adjudicate → session-finalize
 * into a single deterministic, pure-function execution.  Every internal
 * stage runs regardless of prior outcome (no short-circuiting); the
 * final `executionState` reflects the terminal posture (FINALIZED on
 * full success; FAILED on any defect).
 */
export function runOperationalVerification(
  req: OperationalVerificationRequest,
): OperationalVerificationResponse {
  // GREEN-11 Item 1 (G10-C): every field of the request is read EXACTLY ONCE, here, into local constants; nothing below reads
  // the request object again (same rule as runExternalVerificationContract). Object inputs are copied once.
  const {
    requestVersion, attestationBytes: callerBytes, signerKeyId: callerKeyId, trustAnchorBundle: callerBundle,
    verificationContext: callerContext, trustAnchorVersion, issuerId, keyVersion, registry: callerRegistry, bundleVersion: requestBundleVersion,
    nonceHex, counter, pastObservations: callerPast, lastSeenCounterByKeyId: callerLastSeen,
  } = req;
  // GREEN-12 Item 3 (C11-c): the past-observation Set and the counter Map are copied ONCE, before anything else reads a caller
  // object, so a write into them while the pipeline runs cannot reach adjudication.
  const pastObservations = callerPast === undefined ? undefined : snapshotObservationSet(callerPast);
  const lastSeenCounterByKeyId = callerLastSeen === undefined ? undefined : snapshotCounterMap(callerLastSeen);
  if (requestVersion !== 1) {
    throw new Error(`runOperationalVerification: unsupported requestVersion ${String(requestVersion)}`);
  }

  // GREEN-10 (G9-12): same binding as runExternalVerificationContract: issuerId / keyVersion must name exactly signerKeyId, the
  // key that is checked and adjudicated; otherwise refused before any transcript or session (IdentityBindingError).
  // GREEN-11: the frozen key id the binder returns is the ONLY key id used below.
  const checkedKeyId = bindRequestIdentity(callerKeyId, issuerId, keyVersion);
  const attestationBytes = copyBytesOnce(callerBytes);
  const trustAnchorBundle = snapshotTrustAnchorBundle(callerBundle);
  const verificationContext = snapshotVerificationContext(callerContext);
  // The registry entry used for lineage and adjudication must be the one for the bundle the signature is checked against.
  const bundleVersion = bindRequestBundleVersion(requestBundleVersion, trustAnchorBundle.bundleVersion);
  // GREEN-12 Item 3: the registry entry for this bundle version, copied ONCE; topology and adjudication read only this copy.
  const registry = snapshotRegistryEntry(callerRegistry, bundleVersion);

  const stateTransitions: Array<VerificationExecutionState> = ["INITIALIZED"];

  // 1. Verify (7-axis execution).
  const verificationResult = verifyAttestation(
    attestationBytes,
    checkedKeyId,
    trustAnchorBundle,
    verificationContext,
  );
  stateTransitions.push("VERIFIED");

  // 2. Build canonical transcript.
  const transcript = buildOperationalVerificationTranscript({
    attestationBytes,
    trustAnchorVersion,
    issuerId: checkedKeyId.issuerId,
    keyVersion: checkedKeyId.keyVersion,
    verificationResult,
  });

  // 3. Resolve topology lineage.
  let topologyResolution: TopologyResolutionResult;
  try {
    topologyResolution = validateTopology(registry, bundleVersion);
  } catch {
    // Registry miss for bundleVersion — synthesize a FAILED resolution so
    // adjudication can record LINEAGE_INVALID without throwing.
    topologyResolution = {
      resolutionVersion: 1,
      outcome: "FAILED",
      bundleVersion,
      rootKeyId: "",
      traversalOrder: [],
      resolvedNodeCount: 0,
      failures: [],
      failureCodes: [],
    };
  }
  const lineageResolution = projectTopologyToLineage(topologyResolution);

  // 4. Adjudicate replay.
  const adjudicationInput: AdjudicateReplayAttemptInput = {
    attestationHash: transcript.attestationHash,
    signerKeyId: checkedKeyId,
    nonceHex,
    counter,
    registry,
    bundleVersion,
    verifierComposite: verificationResult.composite,
    ...(pastObservations !== undefined ? { pastObservations } : {}),
    ...(lastSeenCounterByKeyId !== undefined ? { lastSeenCounterByKeyId } : {}),
  };
  const adjudication = adjudicateReplayAttempt(adjudicationInput);
  stateTransitions.push("ADJUDICATED");

  // 5. Build + finalize verification session, binding lineage.
  const sessionInput: BuildVerificationSessionInput = {
    transcript,
    lineageResolution,
  };
  const created = buildVerificationSession(sessionInput);
  const session = finalizeVerificationSession(created);

  // 6. Compose operational verdict + terminal execution state.
  // Operational RESOLVED requires BOTH the verifier composite to pass AND
  // the adjudication verdict to be RESOLVED. Either failure → FAILED.
  const operationalVerdict: OperationalReplayVerdict =
    verificationResult.composite && adjudication.verdict === "RESOLVED" ? "RESOLVED" : "FAILED";

  const terminal: VerificationExecutionState =
    operationalVerdict === "RESOLVED" ? "FINALIZED" : "FAILED";
  stateTransitions.push(terminal);

  const serialized = serializeTranscriptDeterministically(transcript);

  return {
    responseVersion: 1,
    executionState: terminal,
    stateTransitions,
    verificationResult,
    transcript,
    session,
    adjudication,
    serializedTranscriptHex: bytesToHex(serialized),
    operationalVerdict,
  };
}

/**
 * Alias surface for replay-aware verification. Identical semantics to
 * runOperationalVerification; preserved as a discoverable export for
 * callers that prefer the replay-centric naming.
 */
export function executeReplayAwareVerification(
  req: OperationalVerificationRequest,
): OperationalVerificationResponse {
  return runOperationalVerification(req);
}
