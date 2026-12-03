// SPDX-License-Identifier: Apache-2.0
// CONTINUOUS-3 Phase 4a (C2-CHAIR-C): the boundary helper, UNWIRED.
//
// A deployer that loads a trust-anchor registry or bundle from JSON holds plain objects, not Maps. If the security-relevant collection
// fields are later restricted to genuine Map / Set shapes (the held Phase 4b restriction, AWAITING-OWNER), that deployer converts at
// its own boundary, ONCE, with this function, under the library's control, instead of handing the plain object to the verifier.
//
// NOT WIRED: no library entry point calls this function, and nothing in the authoritative request path accepts anything new because
// it exists. It is exported from this module only (not from the package's public entry points), for the restriction to use later.
// The inputs the verifier accepts in production are exactly what they were before this file existed.

/** Thrown, before any value is converted, for an input this helper does not accept. `field` names the caller's field. */
export class BoundaryShapeError extends TypeError {
  readonly field: string;
  constructor(field: string, message: string) {
    super(`${field}: ${message}`);
    this.name = "BoundaryShapeError";
    this.field = field;
  }
}

/** How the values of the plain object are taken: as primitives, or as hex strings converted to fresh bytes. */
export type BoundaryValueMode = "primitive" | "hex-bytes";

// Native operations, captured once at module load and uncurried (a later change to Object, Reflect, Map.prototype, String.prototype
// or globalThis.structuredClone cannot redirect them; a change made BEFORE this module loads is outside this boundary, as G12-2).
interface BNatives {
  readonly MapCtor: MapConstructor; readonly U8: Uint8ArrayConstructor; readonly mapSet: (m: unknown, k: unknown, v: unknown) => unknown;
  readonly getProto: (o: object) => unknown; readonly ownKeys: (o: object) => (string | symbol)[];
  readonly getOwnDesc: (o: object, k: PropertyKey) => PropertyDescriptor | undefined; readonly hasOwn: (o: unknown, k: PropertyKey) => boolean;
  readonly objectProto: object; readonly clone: ((v: unknown) => unknown) | undefined; readonly charCodeAt: (s: string, i: number) => number;
}
const B: BNatives = /* @__PURE__ */ (() => {
  const call = Function.prototype.call;
  const u = (f: unknown): never => call.bind(f as (...a: unknown[]) => unknown) as never;
  return Object.freeze({
    MapCtor: Map, U8: Uint8Array, mapSet: u(Map.prototype.set), getProto: Object.getPrototypeOf, ownKeys: Reflect.ownKeys,
    getOwnDesc: Object.getOwnPropertyDescriptor, hasOwn: u(Object.prototype.hasOwnProperty), objectProto: Object.prototype,
    clone: typeof globalThis.structuredClone === "function" ? globalThis.structuredClone : undefined, charCodeAt: u(String.prototype.charCodeAt),
  });
})();

/** The value of one hex digit (0-9, a-f, A-F), or -1. */
function hexDigit(c: number): number {
  if (c >= 48 && c <= 57) return c - 48;
  if (c >= 97 && c <= 102) return c - 87;
  if (c >= 65 && c <= 70) return c - 55;
  return -1;
}
/** Fresh bytes for an even-length hex string, or undefined for anything else. Reads the string with the captured charCodeAt. */
function hexToBytes(s: string): Uint8Array | undefined {
  const n = s.length;
  if (n % 2 !== 0) return undefined;
  const out = new B.U8(n / 2);
  for (let i = 0; i < n; i += 2) {
    const hi = hexDigit(B.charCodeAt(s, i));
    const lo = hexDigit(B.charCodeAt(s, i + 1));
    if (hi < 0 || lo < 0) return undefined;
    out[i / 2] = hi * 16 + lo;
  }
  return out;
}

/**
 * Converts a plain data object into a NEW genuine Map, once, at the caller's boundary.
 *
 * Guarantees (each attacked by name in packages/core/tests/c3-boundary-map.test.ts):
 * - G1 FRESH, DETACHED RESULT: the result is a new Map of this realm built with native operations captured at load; every value is
 *   read exactly once; a later change to the input (or to anything it refers to) does not reach the result, and changing the result
 *   (or its byte values) does not reach the input.
 * - G2 ORDINARY DATA ONLY: accepted only when the input's prototype is this realm's Object.prototype or null and every own property is
 *   an enumerable, string-keyed DATA property (no getter or setter, no symbol key). Anything else is refused: a genuine Map or Set, an
 *   array, a class instance, an object from another realm, a function, a Proxy, null and non-objects.
 * - G3 VALUES: in "primitive" mode every value must be a string, a finite number, a boolean or null, and is stored as is; in
 *   "hex-bytes" mode every value must be an even-length hex string and is stored as fresh bytes. Any other value is refused.
 * - G4 ALL OR NOTHING: a refusal throws BoundaryShapeError naming `field` before the result exists; no partial Map is returned.
 * - G5 NO CALLER CODE for any non-Proxy input: no getter, setter, toString, valueOf, toJSON or Symbol.iterator of the input runs.
 *   A Proxy is refused; the caller code that can run before that refusal is limited to the Proxy's own getPrototypeOf, ownKeys and
 *   getOwnPropertyDescriptor traps (the inspection that decides G2; measured in the trap-counting tests). No get, set, has,
 *   defineProperty, deleteProperty, apply or construct trap runs.
 * - G6 NOT WIRED: no library entry point calls this function.
 * Without structuredClone in the runtime (needed for the Proxy refusal), every input is refused.
 */
export function mapFromPlainObject(input: unknown, field: string, mode: BoundaryValueMode = "primitive"): Map<string, unknown> {
  if (mode !== "primitive" && mode !== "hex-bytes") throw new BoundaryShapeError(field, "unknown value mode");
  if (typeof input !== "object" || input === null) throw new BoundaryShapeError(field, "not an object");
  const CLONE = B.clone;
  if (CLONE === undefined) throw new BoundaryShapeError(field, "structuredClone is unavailable in this runtime; refused");
  const pairs: [string, unknown][] = [];
  // `reason` is set before any refusal; a foreign exception (a throwing Proxy trap, a revoked Proxy, DataCloneError) is never
  // inspected (inspecting a thrown object could run its own traps), it is simply a refusal.
  let reason = "not an ordinary data object (refused)";
  try {
    const p = B.getProto(input);
    if (p !== B.objectProto && p !== null) { reason = "not an ordinary data object (prototype)"; throw 0; }
    const keys = B.ownKeys(input);
    for (let i = 0; i < keys.length; i++) {
      const k = keys[i];
      if (typeof k !== "string") { reason = "symbol-keyed property"; throw 0; }
      const d = B.getOwnDesc(input, k);
      if (d === undefined || !B.hasOwn(d, "value") || d.enumerable !== true) { reason = "accessor or non-enumerable property"; throw 0; }
      const v: unknown = d.value;
      if (mode === "primitive") {
        if (!(typeof v === "string" || typeof v === "boolean" || v === null || (typeof v === "number" && v - v === 0))) {
          reason = "a value is not a string, finite number, boolean or null"; throw 0;
        }
        pairs[pairs.length] = [k, v];
      } else {
        const bytes = typeof v === "string" ? hexToBytes(v) : undefined;
        if (bytes === undefined) { reason = "a value is not an even-length hex string"; throw 0; }
        pairs[pairs.length] = [k, bytes];
      }
    }
    // The Proxy refusal: structuredClone refuses a Proxy (an exotic object) with DataCloneError before invoking any trap. For an input
    // that passed the checks above it runs no caller code (data properties only, primitive values only).
    reason = "not an ordinary data object (a Proxy or another exotic object; refused)";
    CLONE(input);
  } catch {
    throw new BoundaryShapeError(field, reason);
  }
  const out: Map<string, unknown> = new B.MapCtor();
  for (let i = 0; i < pairs.length; i++) {
    const pair = pairs[i] as (typeof pairs)[number]; // i < pairs.length: present (type-only; no iterator, as above)
    B.mapSet(out, pair[0], pair[1]);
  }
  return out;
}
