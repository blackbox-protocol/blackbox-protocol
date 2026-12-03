// SPDX-License-Identifier: Apache-2.0
//
// Pre-registered plan: strict schema, hash pin, Ed25519 COSE_Sign1 signature VERIFICATION (B5: public; signing stays in the referee).
//
// The plan hash is SHA-256 over canonicalBytes(plan) (see canonical.ts). The
// signature (existing core issuer) covers exactly those canonical bytes as its
// payload; verification re-derives the canonical bytes from the parsed plan and
// requires byte equality with the signed payload, so no alternate
// representation is ever substituted.
import {
  verifyAttestation,
  parseEnvelope,
  serializeKeyId,
} from "@blackbox/core";
import type { KeyId, TrustAnchorBundle } from "@blackbox/core";
import { canonicalBytes, hashJson, sha256Hex, CanonicalError } from "./canonical.ts";
import type { Json } from "./canonical.ts";

export type Expected = "ACCEPT" | "REJECT" | "ACCEPT_OR_REJECT" | "ERROR" | "NOT_SUPPORTED";
export const EXPECTED_VALUES: ReadonlyArray<string> = ["ACCEPT", "REJECT", "ACCEPT_OR_REJECT", "ERROR", "NOT_SUPPORTED"];

export interface PlanTest {
  readonly id: string;
  readonly target: string;
  readonly expected: Expected;
}

/**
 * LF1 (Copyright Black Box Protocol): one required, file-backed component of a BB-PLAN-2 plan, in the ES.3
 * component-identity shape checked by core pinned-components.ts (internal module, imported by relative source path). Field values are validated by that check
 * at verification time, so a malformed pin is a verification finding, never a silent skip.
 */
export interface PlanComponent {
  readonly logical_name: string;
  readonly artifact_path: string;
  readonly artifact_sha256: string;
  readonly byte_length?: number;
}

/**
 * BB-PLAN-1: tests only (unchanged; its canonical bytes and hash are as before).
 * BB-PLAN-2 (LF1): tests plus a non-empty `components` list. Every listed component is REQUIRED: a receipt over a
 * BB-PLAN-2 plan is valid only when each component is present and matches its pin (see receipt.ts).
 */
export interface Plan {
  readonly schema: "BB-PLAN-1" | "BB-PLAN-2";
  readonly planId: string;
  readonly tests: ReadonlyArray<PlanTest>;
  readonly components?: ReadonlyArray<PlanComponent>;
}

export class PlanError extends Error {}
export class PinMismatchError extends Error {}

const PLAN_KEYS = ["schema", "planId", "tests"];
const PLAN2_KEYS = ["schema", "planId", "tests", "components"];
const COMPONENT_KEYS = ["logical_name", "artifact_path", "artifact_sha256", "byte_length"];
const TEST_KEYS = ["id", "target", "expected"];

function exactKeys(obj: Record<string, unknown>, allowed: string[], what: string): void {
  for (const k of Object.keys(obj)) if (!allowed.includes(k)) throw new PlanError(`${what}: unexpected key "${k}"`);
  for (const k of allowed) if (!(k in obj)) throw new PlanError(`${what}: missing key "${k}"`);
}

/** Strict structural validation. Unknown keys, wrong types and duplicate test ids are refused. */
export function parsePlan(value: unknown): Plan {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new PlanError("plan must be an object");
  const o = value as Record<string, unknown>;
  const v2 = o["schema"] === "BB-PLAN-2";
  exactKeys(o, v2 ? PLAN2_KEYS : PLAN_KEYS, "plan");
  if (o["schema"] !== "BB-PLAN-1" && !v2) throw new PlanError("plan.schema must be BB-PLAN-1 or BB-PLAN-2");
  if (typeof o["planId"] !== "string" || o["planId"].length === 0) throw new PlanError("plan.planId must be a non-empty string");
  if (!Array.isArray(o["tests"]) || o["tests"].length === 0) throw new PlanError("plan.tests must be a non-empty array");
  const seen = new Set<string>();
  const tests: PlanTest[] = [];
  for (const t of o["tests"] as unknown[]) {
    if (typeof t !== "object" || t === null || Array.isArray(t)) throw new PlanError("plan.tests[] must be objects");
    const to = t as Record<string, unknown>;
    exactKeys(to, TEST_KEYS, "plan.tests[]");
    if (typeof to["id"] !== "string" || to["id"].length === 0) throw new PlanError("test.id must be a non-empty string");
    if (typeof to["target"] !== "string" || to["target"].length === 0) throw new PlanError("test.target must be a non-empty string");
    if (typeof to["expected"] !== "string" || !EXPECTED_VALUES.includes(to["expected"])) throw new PlanError("test.expected is not an allowed value");
    if (seen.has(to["id"])) throw new PlanError(`duplicate test id "${to["id"]}"`);
    seen.add(to["id"]);
    tests.push({ id: to["id"], target: to["target"], expected: to["expected"] as Expected });
  }
  if (!v2) return { schema: "BB-PLAN-1", planId: o["planId"], tests };
  // LF1: structure only (object entries, no unknown keys). Field values are checked as pins at verification.
  const comps = o["components"];
  if (!Array.isArray(comps) || comps.length === 0) throw new PlanError("plan.components must be a non-empty array (BB-PLAN-2)");
  const components: PlanComponent[] = [];
  for (const c of comps as unknown[]) {
    if (typeof c !== "object" || c === null || Array.isArray(c)) throw new PlanError("plan.components[] must be objects");
    for (const k of Object.keys(c)) if (!COMPONENT_KEYS.includes(k)) throw new PlanError(`plan.components[]: unexpected key "${k}"`);
    components.push(c as PlanComponent);
  }
  return { schema: "BB-PLAN-2", planId: o["planId"], tests, components };
}

export function planBytes(plan: Plan): Uint8Array {
  return canonicalBytes(plan as unknown as Json);
}

export function planHash(plan: Plan): string {
  return hashJson(plan as unknown as Json);
}

const HASH_RE = /^[0-9a-f]{64}$/;

/** Pin check used identically by recorder, judge and checker. Throws unless the plan's hash equals the pin. */
export function assertPlanPin(plan: Plan, pinHex: string): string {
  if (!HASH_RE.test(pinHex)) throw new PinMismatchError("pin is not a 64-char lowercase SHA-256 hex string");
  let actual: string;
  try {
    actual = planHash(plan);
  } catch (e) {
    if (e instanceof CanonicalError) throw new PlanError(`plan is not canonicalizable: ${e.message}`);
    throw e;
  }
  if (actual !== pinHex) throw new PinMismatchError(`plan hash ${actual} does not match pin ${pinHex}`);
  return actual;
}

export interface PlanSigner {
  readonly issuerId: string;
  readonly keyVersion: number;
  readonly secretKey: Uint8Array;
  readonly publicKey: Uint8Array;
}

export interface PlanSignatureContext {
  readonly signerKeyId: KeyId;
  readonly bundle: TrustAnchorBundle;
}

/** S8-28 step 4 Part A: the stream of a signed plan, derived from the plan itself (one signed plan per plan, counter 0). */
export function planStreamId(plan: Plan): string {
  return `referee-plan:${planHash(plan)}`;
}

export interface PlanVerification {
  readonly ok: boolean;
  readonly planHash: string | null;
  readonly reason: string | null;
}

/**
 * Verify a signed plan: COSE signature + trust anchor + payload equals the
 * canonical bytes of the plan that is being pinned. Returns a reason on failure.
 */
export function verifySignedPlan(signed: Uint8Array, plan: Plan, ctx: PlanSignatureContext, currentTimestamp: string): PlanVerification {
  const result = verifyAttestation(signed, ctx.signerKeyId, ctx.bundle, { currentTimestamp });
  if (!result.composite) {
    const first = result.perAxisErrors[0];
    return { ok: false, planHash: null, reason: first ? `${first.axis}:${first.code}` : "composite verification failed" };
  }
  const env = parseEnvelope(signed);
  const expected = planBytes(plan);
  if (env.payload.length !== expected.length || !env.payload.every((b, i) => b === expected[i])) {
    return { ok: false, planHash: null, reason: "signed payload is not the canonical bytes of the supplied plan" };
  }
  return { ok: true, planHash: sha256Hex(expected), reason: null };
}

export { serializeKeyId };
