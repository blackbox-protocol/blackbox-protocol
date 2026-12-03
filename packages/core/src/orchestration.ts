// SPDX-License-Identifier: Apache-2.0
// Verification session orchestration substrate.
// Topology-resolution binding — VerificationSession gains an optional
// LineageResolutionRecord field that records the deterministic trust-anchor
// topology resolution outcome for the session's attestation. The record is
// a flat projection of the topology resolver's output; it does not import
// topology runtime types into orchestration.ts (loose coupling preserved).
// The verification transcript surface (transcript.ts) is unchanged — topology
// data lives at the SESSION level only.
//
// Composes a deterministic VerificationSession over the canonical transcript
// surface. The session is the orchestration-layer artifact that external
// auditors (and persistence/integration phases that land later) bind to. It
// is fully replayable: identical transcript inputs produce byte-identical
// sessions under verifier symmetry.
//
// Determinism rules:
// - all fields readonly
// - sessionId is a pure derivation (transcriptHash) — no UUID, no clock
// - stateTransitions is canonical: [CREATED] from build, then
//   [CREATED, VERIFIED, FINALIZED|FAILED] from finalize
// - finalize is a single-shot pure function over a CREATED session +
//   the transcript's composite verdict; calling finalize on any non-CREATED
//   session throws (no implicit re-entry / no late-state mutation)
// - no Date.now, no Math.random, no crypto.randomUUID, no persistence,
//   no networking, no event emission
//
// The sessionVersion literal `1` pins the schema. Schema mutation requires
// a new literal value.

import type { VerificationTranscript } from "./transcript.ts";
import type { AxisVerdicts } from "./types.ts";

export const VERIFICATION_SESSION_STATES = [
  "CREATED",
  "VERIFIED",
  "FINALIZED",
  "FAILED",
] as const;

export type VerificationSessionState = typeof VERIFICATION_SESSION_STATES[number];

export interface VerificationSessionTranscript {
  readonly transcriptVersion: 1;
  readonly attestationHash: string;
  readonly transcriptHash: string;
  readonly trustAnchorVersion: string;
  readonly issuerId: string;
  readonly keyVersion: number;
  readonly composite: boolean;
  readonly axes: AxisVerdicts;
  readonly failureCodes: readonly string[];
}

/**
 * Flat orchestration-layer projection of a trust-anchor topology resolution.
 * Loosely coupled to the topology runtime: orchestration.ts does NOT import
 * topology types directly. The external-verifier path is responsible for
 * translating from the topology resolver's richer result into this flat
 * record before passing it to buildVerificationSession.
 *
 * Determinism: identical resolver outputs MUST produce byte-identical
 * LineageResolutionRecord values; field iteration is canonical.
 */
export interface LineageResolutionRecord {
  readonly resolutionVersion: 1;
  readonly outcome: "RESOLVED" | "FAILED";
  readonly bundleVersion: number;
  readonly rootKeyId: string;
  readonly traversalOrder: readonly string[];
  readonly resolvedNodeCount: number;
  readonly failureCodes: readonly string[];
}

export interface VerificationSession {
  readonly sessionVersion: 1;
  readonly sessionId: string;
  readonly state: VerificationSessionState;
  readonly stateTransitions: readonly VerificationSessionState[];
  readonly transcript: VerificationSessionTranscript;
  readonly trustAnchorVersion: string;
  readonly attestationHash: string;
  readonly transcriptHash: string;
  readonly issuerId: string;
  readonly keyVersion: number;
  readonly composite: boolean;
  readonly failureCodes: readonly string[];
  // Optional lineage resolution record. Absent when the caller did not
  // supply a topology resolution; present + readonly otherwise.
  readonly lineageResolution?: LineageResolutionRecord;
}

export interface BuildVerificationSessionInput {
  readonly transcript: VerificationTranscript;
  readonly lineageResolution?: LineageResolutionRecord;
}

function projectTranscript(t: VerificationTranscript): VerificationSessionTranscript {
  return Object.freeze({
    transcriptVersion: 1 as const,
    attestationHash: t.attestationHash,
    transcriptHash: t.transcriptHash,
    trustAnchorVersion: t.trustAnchorVersion,
    issuerId: t.issuerId,
    keyVersion: t.keyVersion,
    composite: t.composite,
    axes: Object.freeze({
      cryptographic: t.axes.cryptographic,
      semantic: t.axes.semantic,
      authorization: t.axes.authorization,
      temporal: t.axes.temporal,
      revocation: t.axes.revocation,
      replay: t.axes.replay,
      chain: t.axes.chain,
    }),
    failureCodes: Object.freeze([...t.failureCodes]),
  });
}

function projectLineage(r: LineageResolutionRecord): LineageResolutionRecord {
  return Object.freeze({
    resolutionVersion: 1 as const,
    outcome: r.outcome,
    bundleVersion: r.bundleVersion,
    rootKeyId: r.rootKeyId,
    traversalOrder: Object.freeze([...r.traversalOrder]),
    resolvedNodeCount: r.resolvedNodeCount,
    failureCodes: Object.freeze([...r.failureCodes]),
  });
}

/** The composite a transcript must carry: every axis passed, where replay and chain may also be "not_evaluated". */
function derivedComposite(a: VerificationTranscript["axes"]): boolean {
  return a.cryptographic === true && a.semantic === true && a.authorization === true && a.temporal === true && a.revocation === true
    && (a.replay === true || a.replay === "not_evaluated") && (a.chain === true || a.chain === "not_evaluated");
}

export function buildVerificationSession(
  input: BuildVerificationSessionInput,
): VerificationSession {
  const t = input.transcript;
  if (typeof t.transcriptHash !== "string" || t.transcriptHash.length === 0) {
    throw new Error("buildVerificationSession: transcript.transcriptHash is required");
  }
  if (typeof t.trustAnchorVersion !== "string" || t.trustAnchorVersion.length === 0) {
    throw new Error("buildVerificationSession: transcript.trustAnchorVersion is required");
  }
  // A session records a verdict, so a transcript whose composite contradicts its own axes is refused rather than recorded.
  if (t.composite !== derivedComposite(t.axes)) {
    throw new Error("buildVerificationSession: transcript.composite does not match its axes");
  }
  const base = {
    sessionVersion: 1 as const,
    sessionId: t.transcriptHash,
    state: "CREATED" as const,
    stateTransitions: Object.freeze(["CREATED" as VerificationSessionState]),
    transcript: projectTranscript(t),
    trustAnchorVersion: t.trustAnchorVersion,
    attestationHash: t.attestationHash,
    transcriptHash: t.transcriptHash,
    issuerId: t.issuerId,
    keyVersion: t.keyVersion,
    composite: t.composite,
    failureCodes: Object.freeze([...t.failureCodes]),
  };
  if (input.lineageResolution !== undefined) {
    return Object.freeze({ ...base, lineageResolution: projectLineage(input.lineageResolution) });
  }
  return Object.freeze(base);
}

/**
 * GREEN-9: what a session's authority rests on, derived from the session's own fields (no stored field; the transcript and its
 * hash are unchanged).
 * - `REGISTRY_BACKED` only when ALL hold: the session is FINALIZED (composite true); a lineage record is present; its outcome
 *   is RESOLVED; and the session's own key (`issuerId:keyVersion`) is among the authorities that resolution reached
 *   (`traversalOrder`).
 * - `REGISTRY_UNCONFIRMED`: a lineage record is present but any of the above does not hold.
 * - `REQUEST_ONLY`: no lineage record; the session rests on the request's trust-anchor bundle alone (no registry was supplied).
 * On any doubt the weaker value is returned.
 * LIMIT: this is a DERIVED CLASSIFICATION computed from the session's fields. It is NOT a cryptographic attestation of
 * registry provenance: nothing binds the registry into the transcript, and the registry itself is not authenticated by this
 * package (it is caller-supplied and trusted as supplied). It says what this code did with the registry it was handed, not that
 * the registry is genuine.
 */
export type SessionAuthorityBasis = "REGISTRY_BACKED" | "REGISTRY_UNCONFIRMED" | "REQUEST_ONLY";

export function sessionAuthorityBasis(session: VerificationSession): SessionAuthorityBasis {
  const lr = session.lineageResolution;
  if (lr === undefined || lr === null) return "REQUEST_ONLY";
  if (session.state !== "FINALIZED" || session.composite !== true) return "REGISTRY_UNCONFIRMED";
  if (lr.outcome !== "RESOLVED") return "REGISTRY_UNCONFIRMED";
  const signer = `${session.issuerId}:${String(session.keyVersion)}`;
  if (!Array.isArray(lr.traversalOrder) || !lr.traversalOrder.includes(signer)) return "REGISTRY_UNCONFIRMED";
  return "REGISTRY_BACKED";
}

/**
 * GREEN-10 Item 5b: thrown by requireAuthorityBasis when a session does not meet the caller's required authority basis.
 */
export class AuthorityBasisError extends Error {
  readonly code = "AUTHORITY_BASIS_INSUFFICIENT" as const;
  readonly required: string;
  readonly actual: SessionAuthorityBasis | "NOT_FINALIZED";
  constructor(required: string, actual: SessionAuthorityBasis | "NOT_FINALIZED", message: string) {
    super(message);
    this.name = "AuthorityBasisError";
    this.required = required;
    this.actual = actual;
  }
}

// (/* @__PURE__ */: see trust-anchor-registry.ts SIGNER_LINEAGE_FAILURE_CODES; keeps unrelated bundles byte-identical.)
const BASIS_RANK: Readonly<Record<SessionAuthorityBasis, number>> = /* @__PURE__ */ Object.freeze({ REQUEST_ONLY: 0, REGISTRY_UNCONFIRMED: 1, REGISTRY_BACKED: 2 });

/**
 * GREEN-10 Item 5b: ENFORCES a caller's required authority level. Returns the session's basis (sessionAuthorityBasis) when the
 * session is FINALIZED and its basis is at least `required` (REQUEST_ONLY < REGISTRY_UNCONFIRMED < REGISTRY_BACKED). Otherwise it
 * THROWS AuthorityBasisError (code AUTHORITY_BASIS_INSUFFICIENT): a weaker basis is a hard failure, never a result with a weaker
 * label to overlook. A session that is not FINALIZED meets no requirement; an unknown `required` value is refused (fail closed).
 * LIMIT: the basis is a derived classification, not an attestation; meeting REGISTRY_BACKED against an unauthenticated,
 * caller-supplied registry is NOT authenticated revocation (AWAITING-U2).
 */
export function requireAuthorityBasis(session: VerificationSession, required: SessionAuthorityBasis): SessionAuthorityBasis {
  if (typeof required !== "string" || !Object.prototype.hasOwnProperty.call(BASIS_RANK, required)) {
    throw new AuthorityBasisError(String(required), "NOT_FINALIZED", `unknown required authority basis ${JSON.stringify(required)}`);
  }
  if (session.state !== "FINALIZED" || session.composite !== true) {
    throw new AuthorityBasisError(required, "NOT_FINALIZED", `session is ${String(session.state)}, not FINALIZED: it meets no authority requirement`);
  }
  const actual = sessionAuthorityBasis(session);
  if (BASIS_RANK[actual] < BASIS_RANK[required]) {
    throw new AuthorityBasisError(required, actual, `session authority basis ${actual} is weaker than the required ${required}`);
  }
  return actual;
}

export function finalizeVerificationSession(session: VerificationSession): VerificationSession {
  if (session.state !== "CREATED") {
    throw new Error(
      `finalizeVerificationSession: session must be CREATED, was '${session.state}'`,
    );
  }
  const terminal: VerificationSessionState = session.composite ? "FINALIZED" : "FAILED";
  const transitions: ReadonlyArray<VerificationSessionState> = Object.freeze([
    "CREATED",
    "VERIFIED",
    terminal,
  ] as VerificationSessionState[]);
  const base = {
    sessionVersion: 1 as const,
    sessionId: session.sessionId,
    state: terminal,
    stateTransitions: transitions,
    transcript: session.transcript,
    trustAnchorVersion: session.trustAnchorVersion,
    attestationHash: session.attestationHash,
    transcriptHash: session.transcriptHash,
    issuerId: session.issuerId,
    keyVersion: session.keyVersion,
    composite: session.composite,
    failureCodes: session.failureCodes,
  };
  if (session.lineageResolution !== undefined) {
    return Object.freeze({ ...base, lineageResolution: projectLineage(session.lineageResolution) });
  }
  return Object.freeze(base);
}
