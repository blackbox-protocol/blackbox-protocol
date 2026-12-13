// SPDX-License-Identifier: Apache-2.0
//
// Finding-to-receipt bridge. A receipt is an existing core COSE_Sign1/Ed25519
// attestation whose payload is the canonical JSON below. Every field in the
// payload is covered by the signature. A receipt is reported valid only when
// (a) the core verifier accepts it AND (b) the payload bindings are re-derived
// from the supplied evidence (plan, recorder output, judge verdict, checker
// result) and all match. Signature-only acceptance is reported as such.
// CORE-FIX R1 (Copyright Black Box Protocol): the recorder-output hash is recomputed from the retained
// observations; the stored `outputHash` is never trusted alone (see checkRecorderBinding).
// LF1 (Copyright Black Box Protocol): two further bindings are recomputed when every signed field already matches:
// the judge verdict must equal judge(plan, pin, observations) and the checker result must equal check(...), so an
// edited verdict row behind an unchanged stored verdictHash is detected. A BB-PLAN-2 plan's required components are
// checked with core pinned-components.ts (internal module, imported by relative source path); a missing reader, a missing file, a hash mismatch or a malformed pin
// fails closed. Inputs that already failed keep the CORE-FIX validity, reasons and errorCode.
import { verifyAttestation, parseEnvelope } from "@blackbox/core";
import type { KeyId, TrustAnchorBundle } from "@blackbox/core";
import { checkComponentIdentityList } from "../../core/src/pinned-components.ts";
import type { ComponentReader, PinnedComponentFindingCode, PinnedComponentResult } from "../../core/src/pinned-components.ts";
import { assertPlanPin } from "./plan.ts";
import type { Plan } from "./plan.ts";
import { canonicalBytes, hashJson } from "./canonical.ts";
import type { Json } from "./canonical.ts";
import { judge } from "./judge.ts";
import { check } from "./checker.ts";
import type { CheckerResult, Evidence } from "./types.ts";

export interface ReceiptPayload {
  readonly schema: "BB-RECEIPT-1";
  readonly planHash: string;
  readonly recorderOutputHash: string;
  readonly judgeVerdict: string;
  readonly judgeVerdictHash: string;
  readonly checkerResult: string;
  readonly checkerResultHash: string;
  readonly coverageStatus: string;
  readonly coverageLimitationReason: string | null;
}

export const RECEIPT_FIELDS: ReadonlyArray<keyof ReceiptPayload> = [
  "schema",
  "planHash",
  "recorderOutputHash",
  "judgeVerdict",
  "judgeVerdictHash",
  "checkerResult",
  "checkerResultHash",
  "coverageStatus",
  "coverageLimitationReason",
];

export class ReceiptError extends Error {}

// ---------------------------------------------------------------------------
// CORE-FIX R1 (Copyright Black Box Protocol): recorder-output hash binding.
// The stored `recorderOutput.outputHash` is never trusted on its own. The hash is recomputed from the
// retained observations (same canonical body as recorder.ts: { schema, planHash, observations }) and
// compared with the stored value and with the signed receipt payload. A mismatch fails closed with one
// of the codes below.
// ---------------------------------------------------------------------------

export type RecorderBindingCode =
  /** The recorder output is not a well-formed BB-REC-1 object (shape, keys or types). */
  | "RECORDER_OUTPUT_MALFORMED"
  /** The observations hash to the signed value, but the stored `outputHash` was changed. */
  | "RECORDER_STORED_HASH_ALTERED"
  /** Observations that the signed coverage says were recorded are missing (the list was cut short). */
  | "RECORDER_OBSERVATION_TRUNCATED"
  /** The same observations, in a different order from the signed one (detected for plan order). */
  | "RECORDER_OBSERVATION_REORDERED"
  /** Observation content differs from what was signed (any other change, including a shortened field). */
  | "RECORDER_OBSERVATION_EDITED";

const REC_KEYS = ["observations", "outputHash", "planHash", "schema"];
const OBS_KEYS = new Set(["testId", "observed", "detail"]);

/** Recomputes the recorder-output hash from the retained observations. Throws ReceiptError when malformed. */
export function recomputeRecorderOutputHash(rec: unknown): string {
  if (typeof rec !== "object" || rec === null || Array.isArray(rec)) throw new ReceiptError("recorder output is not an object");
  const o = rec as Record<string, unknown>;
  const keys = Object.keys(o).sort();
  if (keys.length !== REC_KEYS.length || keys.some((k, i) => k !== REC_KEYS[i])) throw new ReceiptError("recorder output keys are not exactly schema, planHash, observations, outputHash");
  if (o["schema"] !== "BB-REC-1" || typeof o["planHash"] !== "string" || typeof o["outputHash"] !== "string") throw new ReceiptError("recorder output header is malformed");
  if (!Array.isArray(o["observations"])) throw new ReceiptError("recorder output observations is not an array");
  for (const ob of o["observations"] as unknown[]) {
    if (typeof ob !== "object" || ob === null || Array.isArray(ob)) throw new ReceiptError("observation is not an object");
    for (const [k, v] of Object.entries(ob)) if (!OBS_KEYS.has(k) || typeof v !== "string") throw new ReceiptError("observation has an unexpected key or a non-string value");
    if (typeof (ob as Record<string, unknown>)["testId"] !== "string" || typeof (ob as Record<string, unknown>)["observed"] !== "string") throw new ReceiptError("observation lacks testId or observed");
  }
  return hashJson({ schema: "BB-REC-1", planHash: o["planHash"], observations: o["observations"] } as unknown as Json);
}

/** The test ids the signed payload says were recorded, or null when that cannot be read from the payload. */
function signedObservedIds(plan: Plan, payload: ReceiptPayload): Set<string> | null {
  const all = plan.tests.map((t) => t.id);
  if (payload.coverageStatus === "COMPLETE" && payload.coverageLimitationReason === null) return new Set(all);
  const m = payload.coverageStatus === "INCOMPLETE" && payload.coverageLimitationReason !== null ? /^NOT_RUN: (.+)$/.exec(payload.coverageLimitationReason) : null;
  if (m === null) return null;
  const notRun = new Set((m[1] as string).split(","));
  return new Set(all.filter((id) => !notRun.has(id)));
}

/**
 * Returns null when the retained observations hash to both the stored and the signed recorder-output
 * hash, otherwise the failure code. `signed` is the payload of a receipt whose signature check passed.
 */
export function checkRecorderBinding(plan: Plan, rec: unknown, signed: ReceiptPayload): RecorderBindingCode | null {
  let recomputed: string;
  try {
    recomputed = recomputeRecorderOutputHash(rec);
  } catch {
    return "RECORDER_OUTPUT_MALFORMED";
  }
  const r = rec as { readonly planHash: string; readonly observations: ReadonlyArray<{ readonly testId: string }>; readonly outputHash: string };
  if (recomputed === signed.recorderOutputHash) return r.outputHash === recomputed ? null : "RECORDER_STORED_HASH_ALTERED";
  const ids = r.observations.map((x) => x.testId);
  const expected = signedObservedIds(plan, signed);
  if (expected !== null && ids.length < expected.size && ids.every((id) => expected.has(id))) return "RECORDER_OBSERVATION_TRUNCATED";
  const rank = new Map(plan.tests.map((t, i) => [t.id, i] as const));
  if (ids.every((id) => rank.has(id))) {
    const planOrder = [...r.observations].sort((a, b) => (rank.get(a.testId) as number) - (rank.get(b.testId) as number));
    if (planOrder.some((x, i) => x !== r.observations[i])) {
      const h = hashJson({ schema: "BB-REC-1", planHash: r.planHash, observations: planOrder } as unknown as Json);
      if (h === signed.recorderOutputHash) return "RECORDER_OBSERVATION_REORDERED";
    }
  }
  return "RECORDER_OBSERVATION_EDITED";
}

export function checkerResultHash(cr: CheckerResult): string {
  return hashJson(cr as unknown as Json);
}

export function derivePayload(ev: Evidence): ReceiptPayload {
  const planHash = assertPlanPin(ev.plan, ev.pin);
  const { recorderOutput: rec, judgeVerdict: jv, checkerResult: cr } = ev;
  if (rec.planHash !== planHash || jv.planHash !== planHash || cr.planHash !== planHash) throw new ReceiptError("evidence is bound to a different plan hash");
  // CORE-FIX R1: the stored recorder-output hash must equal the hash recomputed from the observations.
  if (recomputeRecorderOutputHash(rec) !== rec.outputHash) throw new ReceiptError("recorder output hash does not match its observations");
  if (jv.recorderOutputHash !== rec.outputHash) throw new ReceiptError("judge verdict is not bound to this recorder output");
  if (cr.judgeVerdictHash !== jv.verdictHash) throw new ReceiptError("checker result is not bound to this judge verdict");
  return {
    schema: "BB-RECEIPT-1",
    planHash,
    recorderOutputHash: rec.outputHash,
    judgeVerdict: jv.verdict,
    judgeVerdictHash: jv.verdictHash,
    checkerResult: cr.result,
    checkerResultHash: checkerResultHash(cr),
    coverageStatus: jv.coverageStatus,
    coverageLimitationReason: jv.coverageLimitationReason,
  };
}

// ---------------------------------------------------------------------------
// LF1: judge and checker derivation, and required pinned components.
// ---------------------------------------------------------------------------

export type DerivationCode =
  /** The judge verdict differs from the verdict recomputed from the plan and the retained observations. */
  | "JUDGE_VERDICT_NOT_DERIVED"
  /** The checker result differs from the result recomputed from the plan, observations and verdict. */
  | "CHECKER_RESULT_NOT_DERIVED";

export type ComponentPinCode =
  /** The plan declares required components (BB-PLAN-2) but the caller supplied no component reader. */
  | "COMPONENT_READER_MISSING"
  | PinnedComponentFindingCode;

export type ReceiptErrorCode = RecorderBindingCode | DerivationCode | ComponentPinCode;

/** Returns null when the stored judge verdict and checker result are exactly what the Referee derives again. */
export function checkDerivedJudgment(ev: Evidence): DerivationCode | null {
  let jv: unknown;
  try { jv = judge(ev.plan, ev.pin, ev.recorderOutput); } catch { return "JUDGE_VERDICT_NOT_DERIVED"; }
  try {
    if (hashJson(jv as Json) !== hashJson(ev.judgeVerdict as unknown as Json)) return "JUDGE_VERDICT_NOT_DERIVED";
  } catch { return "JUDGE_VERDICT_NOT_DERIVED"; }
  let cr: unknown;
  try { cr = check(ev.plan, ev.pin, ev.recorderOutput, ev.judgeVerdict); } catch { return "CHECKER_RESULT_NOT_DERIVED"; }
  try {
    if (hashJson(cr as Json) !== hashJson(ev.checkerResult as unknown as Json)) return "CHECKER_RESULT_NOT_DERIVED";
  } catch { return "CHECKER_RESULT_NOT_DERIVED"; }
  return null;
}

export type ComponentPinsStatus = "NOT_DECLARED" | "MATCH" | "FAILED";

export interface ComponentPinsCheck {
  readonly status: ComponentPinsStatus;
  readonly code: ComponentPinCode | null;
  readonly result: PinnedComponentResult | null;
}

/**
 * Required-pin enforcement for a plan. BB-PLAN-1 declares no components (NOT_DECLARED). BB-PLAN-2: every component
 * is required; no reader, a missing file, a hash or length mismatch, a malformed pin or an unknown shape -> FAILED.
 */
export function checkPlanComponents(plan: Plan, readComponent: ComponentReader | undefined): ComponentPinsCheck {
  if (plan.schema === "BB-PLAN-1" && plan.components === undefined) return { status: "NOT_DECLARED", code: null, result: null };
  if (plan.schema !== "BB-PLAN-2") return { status: "FAILED", code: "PIN_ENTRY_MALFORMED", result: null };
  if (typeof readComponent !== "function") return { status: "FAILED", code: "COMPONENT_READER_MISSING", result: null };
  const result = checkComponentIdentityList(plan.components, readComponent);
  if (result.ok) return { status: "MATCH", code: null, result };
  return { status: "FAILED", code: (result.findings[0] as { code: PinnedComponentFindingCode }).code, result };
}

export interface VerifyReceiptOptions {
  /** Reads a pinned component: bytes, or null when the file does not exist. Required for BB-PLAN-2 evidence. */
  readonly readComponent?: ComponentReader;
}

/**
 * S8-28 step 4 Part A: the stream of a run's result receipt, DERIVED from what the evidence already holds (the plan hash in
 * the payload, the nonce in the protected header), so anyone can recompute it. Never random, never per referee key.
 * The same plan with the same nonce IS the same run: it lands in the same stream at the same counter. A fresh run needs a
 * fresh nonce. The referee issues one receipt per (plan, nonce).
 */
export function runStreamId(planHashHex: string, nonce: Uint8Array): string {
  return `referee-run:${planHashHex}:${Array.from(nonce, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}

export interface ReceiptVerification {
  readonly valid: boolean;
  readonly signatureValid: boolean;
  readonly bindingsVerified: boolean;
  readonly reasons: ReadonlyArray<string>;
  readonly payload: ReceiptPayload | null;
  /** CORE-FIX R1: recorder-output binding failure code; LF1: also derivation and component-pin codes. Null when none. */
  readonly errorCode: ReceiptErrorCode | null;
  /** LF1: required-pin enforcement result, or null when the evidence was not checked that far. */
  readonly componentPins: ComponentPinsCheck | null;
}

export type NotEvaluatedAxis = "replay" | "chain";

/** The axes of a core verification result that were not evaluated, in axis order (reporting only). */
export function notEvaluatedAxes(axes: { readonly replay: boolean | "not_evaluated"; readonly chain: boolean | "not_evaluated" }): NotEvaluatedAxis[] {
  const out: NotEvaluatedAxis[] = [];
  if (axes.replay === "not_evaluated") out.push("replay");
  if (axes.chain === "not_evaluated") out.push("chain");
  return out;
}

/**
 * VERIFY-NOT-EVALUATED-1 (reporting only; amendment 1): the axes the core verifier returns as "not_evaluated" for this receipt, from
 * the same signature check verifyReceipt runs. Kept apart so that verifyReceipt's result is unchanged, field for field.
 */
export function receiptNotEvaluated(receipt: Uint8Array, signerKeyId: Parameters<typeof verifyAttestation>[1], bundle: Parameters<typeof verifyAttestation>[2], currentTimestamp: string): NotEvaluatedAxis[] {
  return notEvaluatedAxes(verifyAttestation(receipt, signerKeyId, bundle, { currentTimestamp }).axes);
}

function parsePayload(bytes: Uint8Array): ReceiptPayload | null {
  try {
    const o = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as Record<string, unknown>;
    const keys = Object.keys(o).sort();
    const want = [...RECEIPT_FIELDS].sort();
    if (keys.length !== want.length || keys.some((k, i) => k !== want[i])) return null;
    if (o["schema"] !== "BB-RECEIPT-1") return null;
    for (const f of RECEIPT_FIELDS) {
      if (f === "coverageLimitationReason") {
        if (o[f] !== null && typeof o[f] !== "string") return null;
      } else if (typeof o[f] !== "string") return null;
    }
    return o as unknown as ReceiptPayload;
  } catch {
    return null;
  }
}

export function verifyReceipt(
  receipt: Uint8Array,
  signerKeyId: KeyId,
  bundle: TrustAnchorBundle,
  evidence: Evidence | null,
  currentTimestamp: string,
  options: VerifyReceiptOptions = {},
): ReceiptVerification {
  const reasons: string[] = [];
  const res = verifyAttestation(receipt, signerKeyId, bundle, { currentTimestamp });
  const signatureValid = res.composite;
  if (!signatureValid) for (const e of res.perAxisErrors) reasons.push(`${e.axis}:${e.code}`);
  if (!signatureValid) return { valid: false, signatureValid, bindingsVerified: false, reasons, payload: null, errorCode: null, componentPins: null };

  const payload = parsePayload(parseEnvelope(receipt).payload);
  if (payload === null) {
    reasons.push("payload is not a well-formed BB-RECEIPT-1");
    return { valid: false, signatureValid, bindingsVerified: false, reasons, payload: null, errorCode: null, componentPins: null };
  }
  if (evidence === null) {
    reasons.push("no evidence supplied: signature verified but evidence bindings NOT verified");
    return { valid: false, signatureValid, bindingsVerified: false, reasons, payload, errorCode: null, componentPins: null };
  }
  // CORE-FIX R1: recompute the recorder-output hash from the retained observations before any other
  // binding is read. Only runs when the plan pin holds; otherwise derivePayload below rejects as before.
  let pinned = false;
  try { assertPlanPin(evidence.plan, evidence.pin); pinned = true; } catch { pinned = false; }
  if (pinned) {
    const code = checkRecorderBinding(evidence.plan, evidence.recorderOutput, payload);
    if (code !== null) {
      reasons.push(`recorder:${code}`);
      // Kept for callers that matched the pre-fix reason text.
      if (code !== "RECORDER_STORED_HASH_ALTERED" && code !== "RECORDER_OUTPUT_MALFORMED") reasons.push("field recorderOutputHash does not match evidence");
      return { valid: false, signatureValid, bindingsVerified: false, reasons, payload, errorCode: code, componentPins: null };
    }
  }
  let derived: ReceiptPayload | null = null;
  try {
    derived = derivePayload(evidence);
  } catch (e) {
    reasons.push(`evidence rejected: ${e instanceof Error ? e.message : String(e)}`);
  }
  if (derived !== null) {
    for (const f of RECEIPT_FIELDS) if (payload[f] !== derived[f]) reasons.push(`field ${f} does not match evidence`);
  }
  if (derived === null || reasons.length > 0) {
    // Unchanged CORE-FIX outcome for every input that already failed.
    return { valid: false, signatureValid, bindingsVerified: false, reasons, payload, errorCode: null, componentPins: null };
  }
  // LF1: every signed field matches; now the verdict and checker result must be derived again, and pins must hold.
  const d = checkDerivedJudgment(evidence);
  if (d !== null) {
    reasons.push(`derivation:${d}`);
    return { valid: false, signatureValid, bindingsVerified: false, reasons, payload, errorCode: d, componentPins: null };
  }
  const pins = checkPlanComponents(evidence.plan, options.readComponent);
  if (pins.status === "FAILED") {
    reasons.push(`components:${String(pins.code)}`);
    for (const f of pins.result?.findings ?? []) reasons.push(`component ${String(f.logicalName)}: ${f.code}`);
    return { valid: false, signatureValid, bindingsVerified: false, reasons, payload, errorCode: pins.code, componentPins: pins };
  }
  return { valid: signatureValid, signatureValid, bindingsVerified: true, reasons, payload, errorCode: null, componentPins: pins };
}
