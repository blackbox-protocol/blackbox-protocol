// SPDX-License-Identifier: Apache-2.0
// Transcript persistence contract surface.
//
// Pure contract layer ONLY. No persistence implementation, no DB driver,
// no networking. The interfaces below define the shape of records that
// future phases will serialize into durable storage.
//
// All fields readonly. All hashes hex-encoded (lowercase). All bytes
// hex-encoded when expressed inside a record. Schema is pinned via
// `recordVersion: 1`; schema mutation requires a new literal value.

import type { AxisVerdicts } from "./types.ts";
import type { VerificationSessionState } from "./orchestration.ts";

/**
 * Persisted form of a single deterministic verification transcript.
 *
 * Captures the canonical replayable artifact emitted by the transcript
 * builder. Includes the serialized Deterministic-CBOR bytes (hex) so a
 * downstream reader can verify the transcriptHash without re-running the
 * verifier.
 */
export interface PersistedTranscriptEnvelope {
  readonly recordVersion: 1;
  readonly transcriptHash: string;
  readonly attestationHash: string;
  readonly trustAnchorVersion: string;
  readonly issuerId: string;
  readonly keyVersion: number;
  readonly composite: boolean;
  readonly axes: AxisVerdicts;
  readonly failureCodes: readonly string[];
  readonly serializedTranscriptHex: string;
}

/**
 * Persisted form of a single orchestration session.
 *
 * Captures the session's terminal posture (state + transition lineage) and
 * its linkage back to the persisted transcript envelope.
 */
export interface PersistedVerificationRecord {
  readonly recordVersion: 1;
  readonly sessionId: string;
  readonly state: VerificationSessionState;
  readonly stateTransitions: readonly VerificationSessionState[];
  readonly transcriptHash: string;
  readonly trustAnchorVersion: string;
  readonly issuerId: string;
  readonly keyVersion: number;
  readonly composite: boolean;
  readonly failureCodes: readonly string[];
}

/**
 * Replay-record form: combined transcript-envelope + session-record + raw
 * attestation bytes (hex). This is the canonical independently reviewable
 * record that an external verifier consumes to re-run the verification
 * locally and obtain byte-identical outputs.
 */
export interface VerificationReplayRecord {
  readonly recordVersion: 1;
  readonly sessionId: string;
  readonly attestationHash: string;
  readonly transcriptHash: string;
  readonly trustAnchorVersion: string;
  readonly issuerId: string;
  readonly keyVersion: number;
  readonly composite: boolean;
  readonly failureCodes: readonly string[];
  readonly attestationBytesHex: string;
  readonly serializedTranscriptHex: string;
}
