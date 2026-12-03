// SPDX-License-Identifier: Apache-2.0
// Deterministic replay-adjudication runtime.
//
// Pure, byte-stable adjudication of an attestation attempt against a
// caller-supplied past-observation set + last-seen-counter map + trust-anchor
// registry. Identical inputs produce byte-identical results across an
// arbitrary number of executions (verifier symmetry extended to
// operational adjudication).
//
// Strict scope:
// - LOCAL ONLY — no networking, no fetch, no WebSocket, no sockets.
// - DETERMINISTIC — no Date.now, no Math.random, no crypto.randomUUID,
//   no setTimeout, no setInterval, no queueMicrotask.
// - NO PERSISTENCE — past observations are caller-supplied immutable inputs.
// - NO MUTABLE GLOBAL STATE — adjudication functions are pure derivations.
// - NO FEDERATION — single registry / single bundle per adjudication.
// - NO RUNTIME NEGOTIATION — no fallback bundle, no dynamic discovery.

import type { CborKey, CborValue } from "./cbor.ts";
import { cborEncodeDeterministic, sha256 } from "./primitives.ts";
import type { IssuerAuthorityNode } from "./topology.ts";
import { registryRevocationState, resolveAuthority, validateTopology } from "./trust-anchor-registry.ts";
import type { TrustAnchorRegistry } from "./trust-anchor-registry.ts";
import { serializeKeyId } from "./types.ts";
import type { KeyId } from "./types.ts";
import { readKeyIdOnce, snapshotAdjudicationInput, snapshotCounterMap, snapshotObservationSet, snapshotRegistryEntry } from "./identity-binding.ts";

import type {
  AdjudicationTranscript,
  OperationalReplayVerdict,
  ReplayAdjudicationEnvelope,
  ReplayClassification,
  ReplayFailureCode,
} from "./adjudication-contracts.ts";

export const REPLAY_ADJUDICATION_STATES = [
  "CREATED",
  "CLASSIFIED",
  "RESOLVED",
  "FAILED",
] as const;

export type ReplayAdjudicationState = typeof REPLAY_ADJUDICATION_STATES[number];

/**
 * Canonical ordering for failure-code emission. Codes emit in this order
 * regardless of detection order; each code emits at most once per result.
 */
export const REPLAY_FAILURE_CODES = [
  "AUTHORITY_REVOKED",
  "LINEAGE_INVALID",
  "REPLAYED_NONCE_COUNTER",
  "COUNTER_REGRESSION",
  "VERIFIER_AXIS_FAILED",
] as const satisfies ReadonlyArray<ReplayFailureCode>;

export interface ReplayAdjudicationResult {
  readonly resultVersion: 1;
  readonly state: ReplayAdjudicationState;
  readonly stateTransitions: readonly ReplayAdjudicationState[];
  readonly classification: ReplayClassification;
  readonly verdict: OperationalReplayVerdict;
  readonly envelope: ReplayAdjudicationEnvelope;
  readonly transcript: AdjudicationTranscript;
  readonly failureCodes: readonly ReplayFailureCode[];
  readonly authorityStatus: "ACTIVE" | "REVOKED" | "UNKNOWN";
  readonly lineageResolutionOutcome: "RESOLVED" | "FAILED";
  readonly observedReplayKey: string;
}

export interface AdjudicateReplayAttemptInput {
  readonly attestationHash: string;
  readonly signerKeyId: KeyId;
  readonly nonceHex: string;
  readonly counter: bigint;
  readonly registry: TrustAnchorRegistry;
  readonly bundleVersion: number;
  readonly pastObservations?: ReadonlySet<string>;
  readonly lastSeenCounterByKeyId?: ReadonlyMap<string, bigint>;
  readonly verifierComposite?: boolean;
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

/**
 * Computes the canonical replay-key string for a (signerKeyId, nonce, counter)
 * tuple. The replay-key is the deterministic deduplication identifier the
 * caller stores in `pastObservations` to detect re-submissions of the same
 * (signer, nonce, counter) tuple.
 */
export function buildReplayKey(signerKeyId: KeyId, nonceHex: string, counter: bigint): string {
  return `${serializeKeyId(signerKeyId)}:${nonceHex}:${counter.toString()}`;
}

/**
 * Builds the deterministic adjudication envelope projection of the caller's
 * raw inputs. Pure derivation; identical inputs → byte-identical envelope.
 */
export function buildReplayAdjudicationEnvelope(input: {
  readonly attestationHash: string;
  readonly signerKeyId: KeyId;
  readonly nonceHex: string;
  readonly counter: bigint;
  readonly bundleVersion: number;
}): ReplayAdjudicationEnvelope {
  return {
    envelopeVersion: 1,
    attestationHash: input.attestationHash,
    signerKeyId: serializeKeyId(input.signerKeyId),
    nonceHex: input.nonceHex,
    counter: input.counter.toString(),
    bundleVersion: input.bundleVersion,
  };
}

/**
 * Resolves the signer's EFFECTIVE authority from the registry under the supplied bundleVersion, decided through
 * registryRevocationState (GREEN-9, G7-C):
 * - NO_ENTRY, NO_RECORD (absent, malformed or conflicting records), NO_EVIDENCE (no revocation set): undefined;
 * - REVOKED: the single recorded node with `status: "REVOKED"` (a new frozen object; the registry record is not changed),
 *   or undefined when there is no single usable record;
 * - NOT_REVOKED: the node as recorded (ACTIVE).
 * It never returns `status: "ACTIVE"` for a key its own registry revokes or cannot vouch for. Pure derivation.
 */
export function resolveReplayAuthority(
  registry: TrustAnchorRegistry,
  bundleVersion: number,
  signerKeyId: KeyId,
): IssuerAuthorityNode | undefined {
  const state = registryRevocationState(registry, bundleVersion, signerKeyId);
  if (state !== "NOT_REVOKED" && state !== "REVOKED") return undefined;
  const node = resolveAuthority(registry, bundleVersion, signerKeyId);
  if (node === undefined) return undefined;
  if (state === "REVOKED") return Object.freeze({ ...node, status: "REVOKED" as const });
  return node;
}

function dedupeReplayFailureCodes(
  observed: ReadonlyArray<ReplayFailureCode>,
): ReadonlyArray<ReplayFailureCode> {
  const seen = new Set<ReplayFailureCode>(observed);
  const out: Array<ReplayFailureCode> = [];
  for (const code of REPLAY_FAILURE_CODES) {
    if (seen.has(code)) out.push(code);
  }
  return out;
}

function classify(
  authorityStatus: "ACTIVE" | "REVOKED" | "UNKNOWN",
  lineageOutcome: "RESOLVED" | "FAILED",
  replayed: boolean,
): ReplayClassification {
  // Precedence: AUTHORITY_REVOKED > LINEAGE_INVALID > REPLAYED > NEW.
  if (authorityStatus === "REVOKED" || authorityStatus === "UNKNOWN") {
    return "AUTHORITY_REVOKED";
  }
  if (lineageOutcome === "FAILED") return "LINEAGE_INVALID";
  if (replayed) return "REPLAYED";
  return "NEW";
}

function buildAdjudicationDigest(input: {
  readonly envelope: ReplayAdjudicationEnvelope;
  readonly classification: ReplayClassification;
  readonly verdict: OperationalReplayVerdict;
  readonly failureCodes: ReadonlyArray<ReplayFailureCode>;
}): string {
  const m = new Map<CborKey, CborValue>();
  m.set("envelopeVersion", input.envelope.envelopeVersion);
  m.set("attestationHash", input.envelope.attestationHash);
  m.set("signerKeyId", input.envelope.signerKeyId);
  m.set("nonceHex", input.envelope.nonceHex);
  m.set("counter", input.envelope.counter);
  m.set("bundleVersion", input.envelope.bundleVersion);
  m.set("classification", input.classification);
  m.set("verdict", input.verdict);
  const codes: ReadonlyArray<CborValue> = input.failureCodes.map((c) => c);
  m.set("failureCodes", codes);
  const encoded = cborEncodeDeterministic(m);
  return bytesToHex(sha256(encoded));
}

/**
 * Pure adjudication function. Identical inputs produce byte-identical
 * results. Order of internal checks is canonical; no short-circuiting —
 * every detectable defect is recorded into `failureCodes`.
 */
export function adjudicateReplayAttempt(
  input: AdjudicateReplayAttemptInput,
): ReplayAdjudicationResult {
  // GREEN-11 Item 1 (G10-C): every input field is read exactly once, here; the signer key id is copied once (readKeyIdOnce),
  // so the envelope, the replay key, the authority lookup and the counter check all use the same identity and values.
  const {
    attestationHash, signerKeyId: callerKeyId, nonceHex, counter, registry: callerRegistry, bundleVersion, pastObservations: callerPast,
    lastSeenCounterByKeyId: callerLastSeen, verifierComposite,
  } = input;
  const signerKeyId = readKeyIdOnce(callerKeyId);
  // GREEN-12 Item 3 (C11-c): independently owned copies, each read once: the past-observation Set, the counter Map and the
  // registry entry for `bundleVersion` (bundle, records, revocation set). Lineage, authority and replay checks read only these.
  const pastObservations = callerPast === undefined ? undefined : snapshotObservationSet(callerPast);
  const lastSeenCounterByKeyId = callerLastSeen === undefined ? undefined : snapshotCounterMap(callerLastSeen);
  const registry = snapshotRegistryEntry(callerRegistry, bundleVersion);
  const envelope = buildReplayAdjudicationEnvelope({
    attestationHash,
    signerKeyId,
    nonceHex,
    counter,
    bundleVersion,
  });
  const observedReplayKey = buildReplayKey(signerKeyId, nonceHex, counter);

  // 1. Lineage resolution outcome (deterministic over the registry).
  let lineageResolutionOutcome: "RESOLVED" | "FAILED";
  try {
    const resolution = validateTopology(registry, bundleVersion);
    lineageResolutionOutcome = resolution.outcome;
  } catch {
    // Registry miss for bundleVersion → treat as FAILED for adjudication.
    lineageResolutionOutcome = "FAILED";
  }

  // 2. Authority status of the signer's node.
  // GREEN-9: the effective authority from resolveReplayAuthority, which decides through registryRevocationState only (no
  // revocation logic of its own here). No effective record -> UNKNOWN (fail closed). Same labels as GREEN-7.
  const signerNode = resolveReplayAuthority(registry, bundleVersion, signerKeyId);
  const authorityStatus: "ACTIVE" | "REVOKED" | "UNKNOWN" = signerNode === undefined ? "UNKNOWN" : signerNode.status;

  // 3. Replay detection — past observations + counter regression.
  const past = pastObservations ?? new Set<string>();
  const replayed = past.has(observedReplayKey);
  const lastSeenCounter = lastSeenCounterByKeyId?.get(serializeKeyId(signerKeyId));
  const counterRegression = lastSeenCounter !== undefined && counter <= lastSeenCounter;

  // 4. Verifier-axis failure (optional caller-supplied signal).
  const verifierAxisFailed = verifierComposite === false;

  // 5. Accumulate failure codes in canonical order.
  const observed: Array<ReplayFailureCode> = [];
  if (authorityStatus === "REVOKED" || authorityStatus === "UNKNOWN") observed.push("AUTHORITY_REVOKED");
  if (lineageResolutionOutcome === "FAILED") observed.push("LINEAGE_INVALID");
  if (replayed) observed.push("REPLAYED_NONCE_COUNTER");
  if (counterRegression) observed.push("COUNTER_REGRESSION");
  if (verifierAxisFailed) observed.push("VERIFIER_AXIS_FAILED");
  const failureCodes = dedupeReplayFailureCodes(observed);

  // 6. Classification + verdict.
  const replayedFlag = replayed || counterRegression;
  const classification = classify(authorityStatus, lineageResolutionOutcome, replayedFlag);
  let verdict: OperationalReplayVerdict;
  if (classification === "NEW" && failureCodes.length === 0) {
    verdict = "RESOLVED";
  } else {
    verdict = "FAILED";
  }

  // 7. Adjudication digest + transcript.
  const adjudicationDigest = buildAdjudicationDigest({ envelope, classification, verdict, failureCodes });
  const transcript: AdjudicationTranscript = {
    transcriptVersion: 1,
    attestationHash: envelope.attestationHash,
    signerKeyId: envelope.signerKeyId,
    bundleVersion: envelope.bundleVersion,
    classification,
    verdict,
    failureCodes,
    adjudicationDigest,
  };

  // 8. State machine: CREATED → CLASSIFIED → (RESOLVED | FAILED).
  const terminal: ReplayAdjudicationState = verdict === "RESOLVED" ? "RESOLVED" : "FAILED";
  const stateTransitions: ReadonlyArray<ReplayAdjudicationState> = [
    "CREATED",
    "CLASSIFIED",
    terminal,
  ];

  return {
    resultVersion: 1,
    state: terminal,
    stateTransitions,
    classification,
    verdict,
    envelope,
    transcript,
    failureCodes,
    authorityStatus,
    lineageResolutionOutcome,
    observedReplayKey,
  };
}

/**
 * Pure-function determinism assertion. Runs adjudicateReplayAttempt 4 times
 * over the same input, asserts byte-identical adjudicationDigest across all
 * runs, and returns the canonical result. Throws on drift.
 */
export function assertReplayDeterminism(
  input: AdjudicateReplayAttemptInput,
): ReplayAdjudicationResult {
  // GREEN-11 Item 1 (G10-C): the caller's input is read once (snapshotAdjudicationInput); all four runs use that snapshot, so
  // a field that changes between reads cannot make the runs disagree or the result name another key.
  const snapshot = snapshotAdjudicationInput(input);
  const first = adjudicateReplayAttempt(snapshot);
  for (let i = 1; i < 4; i++) {
    const next = adjudicateReplayAttempt(snapshot);
    if (next.transcript.adjudicationDigest !== first.transcript.adjudicationDigest) {
      throw new Error(
        `assertReplayDeterminism: adjudicationDigest drifted at iter ${String(i)}; first=${first.transcript.adjudicationDigest} next=${next.transcript.adjudicationDigest}`,
      );
    }
    if (next.classification !== first.classification) {
      throw new Error(`assertReplayDeterminism: classification drifted at iter ${String(i)}`);
    }
    if (next.verdict !== first.verdict) {
      throw new Error(`assertReplayDeterminism: verdict drifted at iter ${String(i)}`);
    }
  }
  return first;
}
