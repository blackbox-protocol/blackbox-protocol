// SPDX-License-Identifier: Apache-2.0
// Deterministic replay-adjudication contract surfaces.
//
// Pure type contracts. No runtime behavior, no functions. The adjudication
// runtime (`replay-adjudication.ts`) implements over these surfaces; the
// operational verifier (`operational-verifier.ts`) consumes them.
//
// Determinism rules:
// - all fields readonly
// - no Date.now, no Math.random, no crypto.randomUUID
// - schema pinned via `envelopeVersion`/`transcriptVersion` literals
//
// Mutation requires a new literal value.

/**
 * Replay classification — mutually-exclusive primary categorization.
 *
 * NEW: no replay-state defect detected.
 * REPLAYED: same (signerKeyId, nonce, counter) tuple already observed,
 *           OR counter regressed below lastSeenCounter for this signer.
 * LINEAGE_INVALID: trust-anchor topology resolution FAILED for the bundle.
 * AUTHORITY_REVOKED: signer's authority node status is REVOKED.
 *
 * Precedence when multiple defects co-exist:
 *   AUTHORITY_REVOKED > LINEAGE_INVALID > REPLAYED > NEW
 */
export type ReplayClassification =
  | "NEW"
  | "REPLAYED"
  | "LINEAGE_INVALID"
  | "AUTHORITY_REVOKED";

/**
 * Operational replay verdict — the post-adjudication outcome.
 *
 * RESOLVED: classification === "NEW" AND failureCodes is empty.
 * FAILED: any defect detected; classification !== "NEW".
 */
export type OperationalReplayVerdict = "RESOLVED" | "FAILED";

/**
 * Replay failure code — the canonical, deduplicated, axis-ordered code stream
 * emitted alongside a ReplayClassification.
 *
 * Codes emit in REPLAY_FAILURE_CODES canonical order; each code appears at
 * most once even when multiple distinct observations triggered it.
 */
export type ReplayFailureCode =
  | "AUTHORITY_REVOKED"
  | "LINEAGE_INVALID"
  | "REPLAYED_NONCE_COUNTER"
  | "COUNTER_REGRESSION"
  | "VERIFIER_AXIS_FAILED";

/**
 * Replay adjudication envelope — the canonical input projection consumed by
 * the adjudication runtime. envelopeVersion pins the schema; mutation
 * requires a new literal value.
 *
 * counter is encoded as a string (decimal) to preserve bigint precision
 * across JSON serialization and deterministic-CBOR encoding.
 */
export interface ReplayAdjudicationEnvelope {
  readonly envelopeVersion: 1;
  readonly attestationHash: string;
  readonly signerKeyId: string;
  readonly nonceHex: string;
  readonly counter: string;
  readonly bundleVersion: number;
}

/**
 * Adjudication transcript — the canonical independently reviewable record of
 * a single adjudication execution. transcriptVersion pins the schema.
 *
 * adjudicationDigest is SHA-256 over the Deterministic-CBOR encoding of the
 * canonical adjudication map (envelope + classification + verdict +
 * failureCodes) per the runtime contract.
 */
export interface AdjudicationTranscript {
  readonly transcriptVersion: 1;
  readonly attestationHash: string;
  readonly signerKeyId: string;
  readonly bundleVersion: number;
  readonly classification: ReplayClassification;
  readonly verdict: OperationalReplayVerdict;
  readonly failureCodes: readonly ReplayFailureCode[];
  readonly adjudicationDigest: string;
}
