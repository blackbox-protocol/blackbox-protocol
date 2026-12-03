// SPDX-License-Identifier: Apache-2.0
//
// CHECKER. Re-derives the verdict independently from the pinned plan and the
// committed recorder output; it does not import or call the judge. It then
// compares the derived verdict with the judge's claimed verdict, field by field
// (including the verdict hash), and reports AGREE or DISAGREE with reasons.
import { assertPlanPin } from "./plan.ts";
import type { Plan } from "./plan.ts";
import { hashJson } from "./canonical.ts";
import type { Json } from "./canonical.ts";
import type { CheckerResult } from "./types.ts";

export class CheckerInputError extends Error {}

/** Independent restatement of the match rule (deliberately not imported from the judge). */
function checkerAgrees(expected: string, observed: string): boolean {
  return expected === "ACCEPT_OR_REJECT" ? ["ACCEPT", "REJECT"].includes(observed) : expected === observed;
}

const VERDICT_KEYS = ["schema", "planHash", "recorderOutputHash", "results", "verdict", "coverageStatus", "coverageLimitationReason", "verdictHash"];

export function check(plan: Plan, pinHex: string, recorderOutput: unknown, judgeVerdict: unknown): CheckerResult {
  const planHash = assertPlanPin(plan, pinHex);
  if (typeof recorderOutput !== "object" || recorderOutput === null) throw new CheckerInputError("recorder output must be an object");
  if (typeof judgeVerdict !== "object" || judgeVerdict === null || Array.isArray(judgeVerdict)) throw new CheckerInputError("judge verdict must be an object");
  const rec = recorderOutput as { planHash?: unknown; observations?: unknown; outputHash?: unknown; schema?: unknown };
  const jv = judgeVerdict as Record<string, unknown>;
  for (const k of Object.keys(jv)) if (!VERDICT_KEYS.includes(k)) throw new CheckerInputError(`unexpected judge-verdict key "${k}"`);
  if (!Array.isArray(rec.observations)) throw new CheckerInputError("recorder observations must be an array");

  const reasons: string[] = [];
  if (rec.planHash !== planHash) reasons.push("recorder output bound to a different plan hash");
  const recomputedOutputHash = hashJson({ schema: "BB-REC-1", planHash, observations: rec.observations } as unknown as Json);
  if (rec.outputHash !== recomputedOutputHash) reasons.push("recorder outputHash does not match recorded content");

  // Independent derivation: index observations, walk the plan.
  const seen: Record<string, string> = Object.create(null) as Record<string, string>;
  for (const o of rec.observations as Array<{ testId: string; observed: string }>) {
    if (o.testId in seen) reasons.push(`duplicate observation ${o.testId}`);
    seen[o.testId] = o.observed;
  }
  let matches = 0;
  let mismatches = 0;
  const notRun: string[] = [];
  for (const t of plan.tests) {
    if (!(t.id in seen)) notRun.push(t.id);
    else if (checkerAgrees(t.expected, seen[t.id] as string)) matches++;
    else mismatches++;
  }
  for (const id of Object.keys(seen)) if (!plan.tests.some((t) => t.id === id)) reasons.push(`observation for test not in plan: ${id}`);
  const derivedVerdict = mismatches > 0 ? "MISMATCH" : notRun.length > 0 ? "PARTIAL_MATCH" : "ALL_MATCH";
  const derivedCoverage = notRun.length > 0 ? "INCOMPLETE" : "COMPLETE";
  const derivedReason = notRun.length > 0 ? `NOT_RUN: ${notRun.join(",")}` : null;

  if (jv["schema"] !== "BB-JUDGE-1") reasons.push("judge verdict schema is not BB-JUDGE-1");
  if (jv["planHash"] !== planHash) reasons.push("judge verdict bound to a different plan hash");
  if (jv["recorderOutputHash"] !== rec.outputHash) reasons.push("judge verdict bound to a different recorder output hash");
  // per-test rows: re-derive every row independently and compare with what the judge reported
  const derivedRows = plan.tests.map((t) => ({
    testId: t.id,
    expected: t.expected,
    observed: t.id in seen ? (seen[t.id] as string) : "NOT_RUN",
    match: !(t.id in seen) ? "NOT_RUN" : checkerAgrees(t.expected, seen[t.id] as string) ? "MATCH" : "MISMATCH",
  }));
  try {
    if (hashJson(derivedRows as unknown as Json) !== hashJson(jv["results"] as Json)) reasons.push("per-test results rows differ from the independently re-derived rows");
  } catch {
    reasons.push("judge results rows are not canonicalizable");
  }
  if (jv["verdict"] !== derivedVerdict) reasons.push(`verdict ${String(jv["verdict"])} != derived ${derivedVerdict}`);
  if (jv["coverageStatus"] !== derivedCoverage) reasons.push(`coverageStatus ${String(jv["coverageStatus"])} != derived ${derivedCoverage}`);
  if (jv["coverageLimitationReason"] !== derivedReason) reasons.push("coverageLimitationReason differs from derived value");
  if (matches + mismatches + notRun.length !== plan.tests.length) reasons.push("internal count inconsistency");
  const { verdictHash, ...body } = jv;
  if (hashJson(body as unknown as Json) !== verdictHash) reasons.push("verdictHash does not match verdict content");

  const judgeVerdictHash = typeof verdictHash === "string" ? verdictHash : "";
  return {
    schema: "BB-CHECK-1",
    planHash,
    judgeVerdictHash,
    result: reasons.length === 0 ? "AGREE" : "DISAGREE",
    reasons,
  };
}
