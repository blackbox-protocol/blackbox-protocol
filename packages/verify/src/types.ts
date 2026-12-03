// SPDX-License-Identifier: Apache-2.0
//
// Immutable data shapes exchanged between recorder, judge and checker.
// Types only: no runtime state is shared between the three modules.
import type { Plan } from "./plan.ts";

export type Observed = "ACCEPT" | "REJECT" | "ERROR" | "MALFORMED_INPUT" | "NOT_SUPPORTED" | "TIMEOUT";
export const OBSERVED_VALUES: ReadonlyArray<string> = ["ACCEPT", "REJECT", "ERROR", "MALFORMED_INPUT", "NOT_SUPPORTED", "TIMEOUT"];

export interface Observation {
  readonly testId: string;
  readonly observed: Observed;
  readonly detail?: string;
}

export interface RecorderOutput {
  readonly schema: "BB-REC-1";
  readonly planHash: string;
  readonly observations: ReadonlyArray<Observation>;
  readonly outputHash: string;
}

export type MatchState = "MATCH" | "MISMATCH" | "NOT_RUN";
export type JudgeVerdictValue = "ALL_MATCH" | "PARTIAL_MATCH" | "MISMATCH";
export type CoverageStatus = "COMPLETE" | "INCOMPLETE";

export interface JudgeResultRow {
  readonly testId: string;
  readonly expected: string;
  readonly observed: string;
  readonly match: MatchState;
}

export interface JudgeVerdict {
  readonly schema: "BB-JUDGE-1";
  readonly planHash: string;
  readonly recorderOutputHash: string;
  readonly results: ReadonlyArray<JudgeResultRow>;
  readonly verdict: JudgeVerdictValue;
  readonly coverageStatus: CoverageStatus;
  readonly coverageLimitationReason: string | null;
  readonly verdictHash: string;
}

export type CheckerValue = "AGREE" | "DISAGREE";

export interface CheckerResult {
  readonly schema: "BB-CHECK-1";
  readonly planHash: string;
  readonly judgeVerdictHash: string;
  readonly result: CheckerValue;
  readonly reasons: ReadonlyArray<string>;
}

/** The complete evidence set a receipt binds to. */
export interface Evidence {
  readonly plan: Plan;
  readonly pin: string;
  readonly recorderOutput: RecorderOutput;
  readonly judgeVerdict: JudgeVerdict;
  readonly checkerResult: CheckerResult;
}