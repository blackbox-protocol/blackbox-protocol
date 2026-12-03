// SPDX-License-Identifier: Apache-2.0
// Canonical verification transcript surface.
//
// The transcript is the deterministic, replayable, independently reviewable record
// of a single verification execution. It is produced by the verifier-side code
// path and is the canonical artifact downstream reviewers consume.
//
// Determinism rules:
// - all fields readonly
// - field iteration is canonical (length-then-bytewise on CBOR-encoded keys)
// - failureCodes is a stable axis-ordered, axis-internally-stable list
// - no timestamps, no UUIDs, no runtime clocks, no random sources
// - transcriptHash is SHA-256 over the canonical Deterministic-CBOR encoding
//   of the transcript with the `transcriptHash` field itself excluded
//
// The transcriptVersion literal `1` pins the schema. Future schema mutations
// require a new literal value; old verifiers reject unknown versions.

import type { AxisVerdicts } from "./types.ts";

export interface VerificationTranscript {
  readonly transcriptVersion: 1;

  readonly attestationHash: string;
  readonly trustAnchorVersion: string;

  readonly issuerId: string;
  readonly keyVersion: number;

  readonly axes: AxisVerdicts;

  readonly composite: boolean;

  readonly failureCodes: readonly string[];

  readonly transcriptHash: string;
}
