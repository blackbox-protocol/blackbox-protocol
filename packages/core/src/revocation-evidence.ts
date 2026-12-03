// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol.
/**
 * W1-REVOKE-NEG: one reading of a trust-anchor bundle's revocation set, shared by the single-signer and multi-signer
 * verifiers. Fails closed and never throws:
 * - `undefined` is MISSING (no revocation evidence; an explicit empty set is valid evidence meaning "nothing revoked");
 * - anything that is not an object with a `has` function (null, a string, a number, an array, a plain data object that
 *   reached the verifier uncopied) is INVALID;
 * - a `has` that throws or does not answer with a boolean is INVALID.
 * INVALID is never reported as a revoked key.
 */
export type RevocationLookup = "MISSING" | "INVALID" | "REVOKED" | "CLEAR";

type HasFn = (k: string) => unknown;

/**
 * Look each key id up in the revocation set. Returns REVOKED when any key id is present, CLEAR when none is, and MISSING or
 * INVALID as described above (checked before any lookup result is used).
 */
export function lookupRevocation(set: unknown, keyIds: readonly string[]): RevocationLookup {
  if (set === undefined) return "MISSING";
  if (set === null || typeof set !== "object" || Array.isArray(set)) return "INVALID";
  let has: unknown;
  try {
    has = (set as { has?: unknown }).has;
  } catch {
    return "INVALID";
  }
  if (typeof has !== "function") return "INVALID";
  let revoked = false;
  for (const k of keyIds) {
    let hit: unknown;
    try {
      hit = (has as HasFn).call(set, k);
    } catch {
      return "INVALID";
    }
    if (typeof hit !== "boolean") return "INVALID";
    if (hit) revoked = true;
  }
  return revoked ? "REVOKED" : "CLEAR";
}
