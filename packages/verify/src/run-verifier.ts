// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol
//
// LF1: verifier entry point for a Referee run receipt. Both checks are required; neither substitutes for the other:
//   1. Signer trust (W1g, core signer-trust.ts (internal module, imported by relative source path)): the signed trust bundle verifies under the independently
//      configured root; the receipt signer is listed, not revoked and inside its validity window; revocation
//      evidence is present and well formed; the full core verifier accepts the receipt. An optional replay context is
//      passed to this step only, so a tracker consumes the receipt nonce exactly once.
//   2. Referee bindings (receipt.ts verifyReceipt): plan pin, recorder-output hash recomputed from the observations,
//      verdict and checker result derived again, and, for a BB-PLAN-2 plan, every required component present and
//      matching its pin.
// This is the same composition the EU-LIB rounds ran as `verifyFull` outside the repository.
//
// LF1-CLOSE replay binding (Chair Condition A). Every result carries a `replay` report:
//   - A receipt without stream_id reports REPLAY-NOT-AVAILABLE. That is informational only: it is never a replay
//     pass, and when replay protection is required (`requireReplay`) the result FAILS CLOSED (REPLAY_STREAM_ID_MISSING).
//   - When replay protection is required, the receipt stream_id must equal `expectedStreamId` exactly, a tracker must be
//     supplied, and no separate `replayContext` may be given; otherwise the result FAILS CLOSED. These checks run before
//     the core verifier, so a refused receipt never consumes tracker state.
//   - Without `requireReplay`, validity is decided exactly as before (historical verification is not changed).
import { resolveSigner, verifyReceiptUnderRoot } from "../../core/src/signer-trust.ts";
import type { SignerTrustCode, SignerTrustConfig } from "../../core/src/signer-trust.ts";
import { parseCoseSign1, parseProtectedHeaders } from "@blackbox/core";
import type { ReplayTracker, VerificationContext } from "@blackbox/core";
import type { ComponentReader } from "../../core/src/pinned-components.ts";
import { verifyReceipt } from "./receipt-verify.ts";
import type { ReceiptVerification } from "./receipt-verify.ts";
import type { Evidence } from "./types.ts";

export interface RunReceiptInput {
  readonly receipt: Uint8Array;
  /** The root-signed trust bundle (bb-signed-trust-bundle-1) that lists the receipt signer. */
  readonly signedTrustBundle: Uint8Array | null;
  /** The independently configured root; never taken from the bundle or the receipt. */
  readonly trustConfig: SignerTrustConfig;
  readonly evidence: Evidence | null;
  /** RFC 3339 UTC verification time for the core verifier. */
  readonly currentTimestamp: string;
  /** Required for BB-PLAN-2 evidence. */
  readonly readComponent?: ComponentReader;
  /** Optional replay tracking for the signer-trust step (for example { replayTracker, replayMode: "strict" }). */
  readonly replayContext?: Omit<VerificationContext, "currentTimestamp">;
  /** LF1-CLOSE: replay protection is required. Missing or mismatched stream_id, or a missing tracker, fails closed. */
  readonly requireReplay?: ReplayRequirement;
}

export interface ReplayRequirement {
  /** The stream the caller expects; compared with the receipt stream_id byte for byte (no normalisation). */
  readonly expectedStreamId: string;
  /** Consumed only after every other check of the core verifier passes (strict mode). */
  readonly replayTracker: ReplayTracker;
}

/**
 * REPLAY-NOT-AVAILABLE: the receipt has no stream_id (legacy). Informational; never a replay pass.
 * REPLAY-NOT-REQUESTED: the receipt has a stream_id, but no tracker was supplied, so replay was not checked.
 * REPLAY-NOT-EVALUATED: a tracker was supplied, but the core verifier stopped before the replay axis.
 * REPLAY-FIRST-USE: the tracker accepted and consumed the nonce in this (issuer, stream) scope.
 * REPLAY-REJECTED: the replay axis rejected the receipt.
 * REPLAY-REQUIREMENT-FAILED: `requireReplay` was given and could not be met; see `code`.
 * A legacy receipt under `requireReplay` reports REPLAY-NOT-AVAILABLE with code REPLAY_STREAM_ID_MISSING and is not valid.
 */
export type ReplayStatus = "REPLAY-NOT-AVAILABLE" | "REPLAY-NOT-REQUESTED" | "REPLAY-NOT-EVALUATED" | "REPLAY-FIRST-USE" | "REPLAY-REJECTED" | "REPLAY-REQUIREMENT-FAILED";
export type ReplayFailureCode = "REPLAY_STREAM_ID_MISSING" | "REPLAY_STREAM_ID_MISMATCH" | "REPLAY_TRACKER_MISSING" | "REPLAY_REQUIREMENT_MALFORMED" | "REPLAY_CONTEXT_CONFLICT" | "REPLAY_RECEIPT_UNREADABLE";

export interface ReplayReport {
  readonly required: boolean;
  readonly status: ReplayStatus;
  /** Set when a replay requirement failed (the result is then never valid); null otherwise. */
  readonly code: ReplayFailureCode | null;
  /** The receipt stream_id, or null when absent or unreadable. */
  readonly streamId: string | null;
  /** False for a receipt without stream_id. */
  readonly available: boolean;
}

/** Reads the receipt stream_id without verifying anything. `readable: false` when the envelope does not parse. */
export function receiptStreamId(receipt: Uint8Array): { readonly readable: boolean; readonly streamId: string | null } {
  try {
    const h = parseProtectedHeaders(parseCoseSign1(receipt).protectedHeaders);
    return { readable: true, streamId: h.streamId ?? null };
  } catch {
    return { readable: false, streamId: null };
  }
}

/** Replay availability of a receipt on its own: REPLAY-NOT-AVAILABLE for a receipt without stream_id. */
export function receiptReplayAvailability(receipt: Uint8Array): { readonly status: "REPLAY-NOT-AVAILABLE" | "STREAM-ID-PRESENT" | "UNREADABLE"; readonly streamId: string | null } {
  const s = receiptStreamId(receipt);
  return { status: !s.readable ? "UNREADABLE" : s.streamId === null ? "REPLAY-NOT-AVAILABLE" : "STREAM-ID-PRESENT", streamId: s.streamId };
}

export interface RunReceiptVerification {
  readonly valid: boolean;
  /** LF1-CLOSE: replay report; see ReplayStatus. */
  readonly replay: ReplayReport;
  /** `axisErrors`: core verifier axis errors ("axis:code") when the core step ran, for example a replay rejection. */
  readonly trust: { readonly ok: boolean; readonly code: SignerTrustCode; readonly detail: string; readonly axisErrors: ReadonlyArray<string> };
  /** Null when signer trust failed before a core bundle for the Referee check could be resolved. */
  readonly referee: ReceiptVerification | null;
}

/** Checks a replay requirement before any tracker is touched. Returns the failure code, or null when it can proceed. */
function requirementFailure(input: RunReceiptInput, s: { readonly readable: boolean; readonly streamId: string | null }): ReplayFailureCode | null {
  const q = input.requireReplay as Partial<ReplayRequirement> | null | undefined;
  if (q === null || typeof q !== "object" || typeof q.expectedStreamId !== "string" || q.expectedStreamId.length === 0) return "REPLAY_REQUIREMENT_MALFORMED";
  if (input.replayContext !== undefined) return "REPLAY_CONTEXT_CONFLICT";
  if (q.replayTracker === undefined || q.replayTracker === null) return "REPLAY_TRACKER_MISSING";
  if (!s.readable) return "REPLAY_RECEIPT_UNREADABLE";
  if (s.streamId === null) return "REPLAY_STREAM_ID_MISSING";
  if (s.streamId !== q.expectedStreamId) return "REPLAY_STREAM_ID_MISMATCH";
  return null;
}

export function verifyRunReceipt(input: RunReceiptInput): RunReceiptVerification {
  const s = receiptStreamId(input.receipt);
  const required = input.requireReplay !== undefined;
  const failure = required ? requirementFailure(input, s) : null;
  // A failed requirement: the remaining checks still run for diagnostics, but WITHOUT any tracker, so no state is consumed.
  const replayCtx: Omit<VerificationContext, "currentTimestamp"> | undefined = !required ? input.replayContext
    : failure !== null ? undefined : { replayTracker: input.requireReplay!.replayTracker, replayMode: "strict" };
  const ctx: VerificationContext = { ...(replayCtx ?? {}), currentTimestamp: input.currentTimestamp };
  const t = verifyReceiptUnderRoot(input.receipt, input.signedTrustBundle, input.trustConfig, ctx);
  const trust = { ok: t.ok, code: t.code, detail: t.detail, axisErrors: (t.verification?.perAxisErrors ?? []).map((e) => `${e.axis}:${e.code}`) };
  const replay = replayReport(required, failure, s, replayCtx?.replayTracker !== undefined, t.verification?.axes.replay, trust.axisErrors);
  const replayOk = failure === null && (!required || replay.status === "REPLAY-FIRST-USE");
  if (!t.ok || t.signer === undefined) return { valid: false, replay, trust, referee: null };
  const r = resolveSigner(input.signedTrustBundle, input.trustConfig, t.signer.keyId, input.currentTimestamp);
  if (!r.ok || r.coreBundle === undefined || r.coreKeyId === undefined) return { valid: false, replay, trust, referee: null };
  const referee = verifyReceipt(input.receipt, r.coreKeyId, r.coreBundle, input.evidence, input.currentTimestamp,
    input.readComponent === undefined ? {} : { readComponent: input.readComponent });
  return { valid: t.ok && referee.valid && replayOk, replay, trust, referee };
}

function replayReport(required: boolean, failure: ReplayFailureCode | null, s: { readonly streamId: string | null }, trackerUsed: boolean,
  axis: boolean | "not_evaluated" | undefined, axisErrors: ReadonlyArray<string>): ReplayReport {
  const base = { required, streamId: s.streamId, available: s.streamId !== null };
  if (failure === "REPLAY_STREAM_ID_MISSING") return { ...base, status: "REPLAY-NOT-AVAILABLE", code: failure };
  if (failure !== null) return { ...base, status: "REPLAY-REQUIREMENT-FAILED", code: failure };
  if (s.streamId === null) return { ...base, status: "REPLAY-NOT-AVAILABLE", code: null };
  if (!trackerUsed) return { ...base, status: "REPLAY-NOT-REQUESTED", code: null };
  if (axis === true) return { ...base, status: "REPLAY-FIRST-USE", code: null };
  if (axis === false || axisErrors.some((e) => e.startsWith("replay:"))) return { ...base, status: "REPLAY-REJECTED", code: null };
  return { ...base, status: "REPLAY-NOT-EVALUATED", code: null };
}
