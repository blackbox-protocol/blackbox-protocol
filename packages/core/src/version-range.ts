// SPDX-License-Identifier: Apache-2.0
// GREEN-12 Item 4 (C11-d): the ONE representable domain for key_version and bundle_version, used by issuance, the header builders,
// parsing, registry lookup, gate signing and version comparison: a non-negative SAFE integer, 0 .. Number.MAX_SAFE_INTEGER
// (2^53 - 1). Every site that checks a version calls `versionRangeProblem` and throws its own error class with the text it returns,
// so the domain and the error text live here only. On the read side a CBOR integer arrives as a JavaScript number or bigint; a
// bigint is checked BEFORE any conversion, so a value that cannot survive `Number()` is refused, never rounded.
// No receipt format changes: every encoding inside the domain parses exactly as before.

/** The largest accepted version (2^53 - 1, equal to Number.MAX_SAFE_INTEGER; written as a literal so that a bundle that does not
 *  use it, such as the referee honesty kit whose bytes are pinned, drops it). */
export const VERSION_MAX = 9007199254740991;

/** True only for a JavaScript number that is a non-negative safe integer. */
export function isVersionInRange(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
}

function show(v: unknown): string {
  if (typeof v === "bigint") return `${v.toString()} (bigint)`;
  if (typeof v === "number") return Object.is(v, -0) ? "-0" : String(v);
  return `${typeof v} ${String(v)}`;
}

/**
 * `null` when `v` is in the domain (a number that is a non-negative safe integer, or a bigint in 0 .. 2^53 - 1); otherwise the
 * shared error text naming `field`. A bigint is compared as a bigint, before any conversion.
 */
export function versionRangeProblem(field: string, v: unknown): string | null {
  // (-0 is in the domain: the deterministic encoder writes it as the integer 0, which parses back as 0.)
  if (typeof v === "bigint" ? v >= 0n && v <= BigInt(VERSION_MAX) : isVersionInRange(v)) return null;
  // The text keeps both phrasings the existing issuance tests match ("must be non-negative integer", "must be a non-negative").
  return `${field} must be non-negative integer: ${field} must be a non-negative integer no greater than ${String(VERSION_MAX)} (Number.MAX_SAFE_INTEGER); got ${show(v)}`;
}

/** Throws `new ErrorClass(text)` when `v` is outside the domain; returns `v` as an exact JavaScript number otherwise. */
export function requireVersion(field: string, v: unknown, ErrorClass: new (message: string) => Error): number {
  const problem = versionRangeProblem(field, v);
  if (problem !== null) throw new ErrorClass(problem);
  return Number(v);
}
