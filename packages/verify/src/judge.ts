// SPDX-License-Identifier: Apache-2.0
//
// JUDGE. Permitted inputs: the pinned plan and a RecorderOutput whose hash and
// plan binding verify. Anything else (extra keys, wrong hashes, unknown tests)
// is refused. The judge has no access to files, processes or the network.
import { assertPlanPin } from "./plan.ts";
import type { Plan } from "./plan.ts";
import { hashJson } from "./canonical.ts";
import type { Json } from "./canonical.ts";
import { OBSERVED_VALUES } from "./types.ts";
import type { JudgeResultRow, JudgeVerdict, RecorderOutput } from "./types.ts";

export class JudgeInputError extends Error {}

/** Match rule: ACCEPT_OR_REJECT is satisfied by an observed ACCEPT or REJECT; every other expectation needs the identical verdict. */
function judgeMatches(expected: string, observed: string): boolean {
  if (expected === "ACCEPT_OR_REJECT") return observed === "ACCEPT" || observed === "REJECT";
  return observed === expected;
}

const REC_KEYS = ["schema", "planHash", "observations", "outputHash"];

export function judge(plan: Plan, pinHex: string, recorderOutput: unknown): JudgeVerdict {
  const planHash = assertPlanPin(plan, pinHex);
  if (typeof recorderOutput !== "object" || recorderOutput === null || Array.isArray(recorderOutput)) throw new JudgeInputError("recorder output must be an object");
  const rec = recorderOutput as Record<string, unknown>;
  for (const k of Object.keys(rec)) if (!REC_KEYS.includes(k)) throw new JudgeInputError(`unexpected recorder-output key "${k}"`);
  for (const k of REC_KEYS) if (!(k in rec)) throw new JudgeInputError(`missing recorder-output key "${k}"`);
  if (rec["schema"] !== "BB-REC-1") throw new JudgeInputError("recorder output schema must be BB-REC-1");
  if (rec["planHash"] !== planHash) throw new JudgeInputError("recorder output is bound to a different plan hash");
  if (!Array.isArray(rec["observations"])) throw new JudgeInputError("observations must be an array");
  const expectedHash = hashJson({ schema: "BB-REC-1", planHash, observations: rec["observations"] } as unknown as Json);
  if (rec["outputHash"] !== expectedHash) throw new JudgeInputError("recorder output hash does not match its content");

  const byId = new Map<string, string>();
  for (const o of rec["observations"] as unknown[]) {
    const ob = o as { testId?: unknown; observed?: unknown };
    if (typeof ob.testId !== "string" || typeof ob.observed !== "string" || !OBSERVED_VALUES.includes(ob.observed)) throw new JudgeInputError("malformed observation");
    if (!plan.tests.some((t) => t.id === ob.testId)) throw new JudgeInputError(`observation for test not in plan: ${ob.testId}`);
    if (byId.has(ob.testId)) throw new JudgeInputError(`duplicate observation: ${ob.testId}`);
    byId.set(ob.testId, ob.observed);
  }

  const results: JudgeResultRow[] = plan.tests.map((t) => {
    const obs = byId.get(t.id);
    if (obs === undefined) return { testId: t.id, expected: t.expected, observed: "NOT_RUN", match: "NOT_RUN" as const };
    return { testId: t.id, expected: t.expected, observed: obs, match: judgeMatches(t.expected, obs) ? ("MATCH" as const) : ("MISMATCH" as const) };
  });
  const missing = results.filter((r) => r.match === "NOT_RUN").map((r) => r.testId);
  const mismatched = results.some((r) => r.match === "MISMATCH");
  const verdict = mismatched ? "MISMATCH" : missing.length > 0 ? "PARTIAL_MATCH" : "ALL_MATCH";
  const coverageStatus = missing.length > 0 ? "INCOMPLETE" : "COMPLETE";
  const coverageLimitationReason = missing.length > 0 ? `NOT_RUN: ${missing.join(",")}` : null;
  const body = {
    schema: "BB-JUDGE-1",
    planHash,
    recorderOutputHash: rec["outputHash"] as string,
    results,
    verdict,
    coverageStatus,
    coverageLimitationReason,
  };
  return { ...body, verdictHash: hashJson(body as unknown as Json) } as JudgeVerdict;
}

export type { RecorderOutput };
