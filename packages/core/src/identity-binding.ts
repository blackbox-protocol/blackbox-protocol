// SPDX-License-Identifier: Apache-2.0
// GREEN-10 Item 1 (G9-12): binding of a request's separately supplied identity (issuerId, keyVersion) to the key whose signature
// is checked (signerKeyId). The checked key is the only identity that may be used for authorization, for the transcript and for
// any classification; a request that names a different identity is refused before any transcript or session exists.
//
// Comparison rule (items\1-identity-formats.md): field by field on the typed values, one shared function, no normalisation.
// - issuerId: a JavaScript string, non-empty (as the protected header and a well-formed registry node require), compared with ===.
// - keyVersion: a JavaScript number that is a safe, non-negative integer (as the protected header's key_version and a
//   well-formed registry node require), compared with ===.
// No trimming, case-folding, numeric coercion or string concatenation: "a:1" + 2 and "a" + "1:2" both serialize to "a:1:2"
// under serializeKeyId, but they are never equal here (the second is not a key id at all).

import type { KeyId, MlDsaVerificationContext, TrustAnchorBundle, VerificationContext } from "./types.ts";
import { isVersionInRange } from "./version-range.ts";
// CONTINUOUS-2 Phase 3: the brand readers for the library-built SealedMap / SealedSet of the trust-anchor registry.
import { sealedMapContents, sealedSetContents } from "./trust-anchor-registry.ts";

export type IdentityBindingCode = "SIGNER_KEY_ID_MALFORMED" | "REQUEST_IDENTITY_MALFORMED" | "IDENTITY_MISMATCH" | "BUNDLE_VERSION_MISMATCH";
export type IdentityBindingField = "issuerId" | "keyVersion" | "signerKeyId" | "bundleVersion";

/** Thrown when a request's identity is not exactly the checked key's identity. `field` names the field that differs. */
export class IdentityBindingError extends Error {
  readonly code: IdentityBindingCode;
  readonly field: IdentityBindingField;
  constructor(code: IdentityBindingCode, field: IdentityBindingField, message: string) {
    super(message);
    this.name = "IdentityBindingError";
    this.code = code;
    this.field = field;
  }
}

function isIssuerId(v: unknown): v is string {
  return typeof v === "string" && v.length > 0;
}

// GREEN-12 Item 4: the shared domain (version-range.ts); unchanged values.
function isKeyVersion(v: unknown): v is number {
  return isVersionInRange(v);
}

/** True only for a value with a non-empty string issuerId and a safe non-negative integer keyVersion. */
export function isWellFormedKeyId(k: unknown): k is KeyId {
  if (typeof k !== "object" || k === null) return false;
  const o = k as Record<string, unknown>;
  return isIssuerId(o["issuerId"]) && isKeyVersion(o["keyVersion"]);
}

/** The shared comparison: both well-formed key ids, issuerId === issuerId and keyVersion === keyVersion. */
export function sameKeyId(a: unknown, b: unknown): boolean {
  if (!isWellFormedKeyId(a) || !isWellFormedKeyId(b)) return false;
  return a.issuerId === b.issuerId && a.keyVersion === b.keyVersion;
}

const show = (v: unknown): string => (typeof v === "string" ? JSON.stringify(v) : `${typeof v} ${String(v)}`);

/**
 * Binds a request's separately supplied (issuerId, keyVersion) to the checked key `signerKeyId`. Returns a frozen copy of the
 * checked key id; throws IdentityBindingError (SIGNER_KEY_ID_MALFORMED, REQUEST_IDENTITY_MALFORMED or IDENTITY_MISMATCH, with
 * the field) otherwise. Pure; never builds anything.
 */
export function bindRequestIdentity(signerKeyId: unknown, issuerId: unknown, keyVersion: unknown): KeyId {
  if (typeof signerKeyId !== "object" || signerKeyId === null) {
    throw new IdentityBindingError("SIGNER_KEY_ID_MALFORMED", "signerKeyId", "signerKeyId is not a key id object");
  }
  // GREEN-11 Item 1 (G10-C): each field of the checked key id is read exactly once; the checks, the comparison and the
  // returned frozen copy all use those two values.
  const { issuerId: checkedIssuerId, keyVersion: checkedKeyVersion } = signerKeyId as Record<string, unknown>;
  if (!isIssuerId(checkedIssuerId)) {
    throw new IdentityBindingError("SIGNER_KEY_ID_MALFORMED", "issuerId", `signerKeyId.issuerId is not a non-empty string (${show(checkedIssuerId)})`);
  }
  if (!isKeyVersion(checkedKeyVersion)) {
    throw new IdentityBindingError("SIGNER_KEY_ID_MALFORMED", "keyVersion", `signerKeyId.keyVersion is not a safe non-negative integer (${show(checkedKeyVersion)})`);
  }
  if (!isIssuerId(issuerId)) {
    throw new IdentityBindingError("REQUEST_IDENTITY_MALFORMED", "issuerId", `request issuerId is not a non-empty string (${show(issuerId)})`);
  }
  if (!isKeyVersion(keyVersion)) {
    throw new IdentityBindingError("REQUEST_IDENTITY_MALFORMED", "keyVersion", `request keyVersion is not a safe non-negative integer (${show(keyVersion)})`);
  }
  if (issuerId !== checkedIssuerId) {
    throw new IdentityBindingError("IDENTITY_MISMATCH", "issuerId", `request issuerId ${show(issuerId)} is not the checked key's issuerId ${show(checkedIssuerId)}`);
  }
  if (keyVersion !== checkedKeyVersion) {
    throw new IdentityBindingError("IDENTITY_MISMATCH", "keyVersion", `request keyVersion ${String(keyVersion)} is not the checked key's keyVersion ${String(checkedKeyVersion)}`);
  }
  return Object.freeze({ issuerId: checkedIssuerId, keyVersion: checkedKeyVersion });
}

// ---------------------------------------------------------------------------------------------------------------------------
// GREEN-11 Item 1 (G10-C): read-once helpers. An entrypoint reads each field of its request exactly once, at the top, into
// local constants; a caller's object-valued input (a key id, a trust-anchor bundle, a verification context, byte input) is
// copied ONCE by one of these helpers, and only the copy is used afterwards. Each helper reads each field of its argument
// exactly once and preserves presence (an absent optional field stays absent), so a plain request gives byte-identical results.
// A non-object argument is returned unchanged, so the downstream behaviour for malformed input is the same as before.

/** A frozen { issuerId, keyVersion } copy, each field read once. */
export function readKeyIdOnce(k: KeyId): KeyId {
  if (typeof k !== "object" || k === null) return k;
  const { issuerId, keyVersion } = k;
  return Object.freeze({ issuerId, keyVersion });
}

/** A copy of caller-supplied bytes made once (a later change to the caller's array does not reach the copy). */
export function copyBytesOnce(b: Uint8Array): Uint8Array {
  return b instanceof Uint8Array ? new Uint8Array(b) : b;
}

// GREEN-12 (Item 8 prep, G12-10): `copy` turns each field into its owned copy AT THE MOMENT IT IS READ, before the next field is
// read, so a getter on a later field cannot change an earlier field's contents before they are copied (depth first, field order).
function presentOnce<T extends object>(src: T, keys: readonly (keyof T)[], copy?: (k: string, v: unknown) => unknown): T {
  const out: Record<string, unknown> = {};
  for (const k of keys) if (k in src) { const v = src[k]; out[k as string] = copy === undefined ? v : copy(k as string, v); }
  return Object.freeze(out) as T;
}

// ---------------------------------------------------------------------------------------------------------------------------
// GREEN-12 Item 3 (C11-c): INDEPENDENTLY OWNED copies below the top level. Freezing a Map or a Set does not freeze its contents
// and a frozen object can still hold a caller's byte array, so every security-relevant nested value the verification paths read is
// COPIED once, depth first in field order, and only the copy is used: byte arrays (new bytes, never a view), arrays (length read
// once, each element once), key-id records, registry records (nodes, edges), Maps (rebuilt as a new Map over one iteration, values
// copied) and Sets (rebuilt as a new Set over one iteration). CONTINUOUS-1 Phase 3: a map- or set-like value that cannot be
// iterated is no longer wrapped in a memo: it is refused (see the accepted shapes below). Values that are not objects are passed through unchanged, so malformed
// input fails exactly as before. Deliberately NOT copied (behaviour objects, not data): the replay tracker, the ML-DSA verifier
// function. Not deep-copied: arbitrary caller objects outside the enumerated fields (items\3-nested-reads.csv).

const isObj = (v: unknown): v is object => typeof v === "object" && v !== null;

/** Bytes copied into a new buffer (a later change to the caller's array, or to a buffer it views, does not reach the copy). */
function ownBytes(v: unknown): unknown {
  return v instanceof Uint8Array ? Uint8Array.from(v) : v;
}

/** An array read once (length once, each element once), each element passed through `each`, frozen. Non-arrays unchanged. */
function copyArrayOnce(a: unknown, each: (v: unknown) => unknown): unknown {
  if (!Array.isArray(a)) return a;
  const n = a.length;
  const out: unknown[] = [];
  for (let i = 0; i < n; i++) out.push(each(a[i]));
  return Object.freeze(out);
}

/** A { issuerId, keyVersion } record copied once. Non-objects unchanged. */
function copyKeyIdRecord(v: unknown): unknown {
  if (!isObj(v)) return v;
  const { issuerId, keyVersion } = v as Record<string, unknown>;
  return Object.freeze({ issuerId, keyVersion });
}

/** Any record (registry node or edge) copied once: each own enumerable field read once. Non-objects unchanged. */
function copyRecord(v: unknown): unknown {
  return isObj(v) ? Object.freeze({ ...(v as Record<string, unknown>) }) : v;
}

// ---------------------------------------------------------------------------------------------------------------------------
// CONTINUOUS-2 Phase 3 (C1-CHAIR-C, Chair ruling 3): STRICT shapes. CONTINUOUS-1 accepted any object with callable keys() and get()
// (tested before iterability) and any iterable, and called the caller's own functions to copy them. Now ONLY these are accepted:
//
//   GENUINE_MAP   an object carrying the [[MapData]] internal slot (a real Map of ANY realm), identified by calling the NATIVE
//                 Map.prototype size getter captured at module load: it throws TypeError for anything without the slot (a plain
//                 object, a class instance, a Proxy, even a Proxy whose target is a real Map), runs no caller code and cannot be
//                 spoofed (internal slots are not properties; Symbol.hasInstance, prototypes and own properties play no part).
//                 Read ONLY with the native Map.prototype.forEach captured at load: an own entries / get / keys / forEach / has /
//                 size / Symbol.iterator on the object is never called. A key stored with the value `undefined` keeps has() true.
//   GENUINE_SET   the same with the [[SetData]] slot (native Set.prototype size getter; native Set.prototype.forEach).
//   SEALED_MAP / SEALED_SET  the trust-anchor registry's own library-built sealed collections (trust-anchor-registry.ts, GREEN-2),
//                 recognised by their private-field brand (`#m in o`: no caller code, cannot be carried by any other object) and
//                 read through the genuine Map / Set inside them with the same native operations (their methods are never called).
//   ORDINARY_DATA an explicitly validated ordinary data object, copied as an EMPTY container (its meaning before: every lookup
//                 missed). Validated, in this order: (1) its prototype is this realm's Object.prototype or null; (2) every own
//                 property (string and symbol keys) is a DATA property (no getter or setter) whose value is a primitive; (3) the
//                 native structuredClone captured at load accepts it. Step 3 is the Proxy strategy: structuredClone refuses every
//                 Proxy (an exotic object) with DataCloneError BEFORE invoking any trap, so a Proxy over a plain object is refused
//                 whatever its traps answered in steps 1-2; for a genuine object that passed steps 1-2 it runs no caller code (no
//                 accessors, primitive values only). Without structuredClone in the runtime, the ORDINARY_DATA class is refused.
//
// Everything else that is an object is REFUSED with UnsupportedInputShapeError before any of its functions runs: duck-typed
// collection interfaces (keys()+get() objects, get/has objects, arrays, generators and other iterables), Proxies masquerading as
// collections or as ordinary objects, accessor-bearing objects, ordinary objects holding object values. Non-objects are passed
// through unchanged, so malformed input fails exactly as before.

/** CONTINUOUS-1 Phase 3: thrown, before any decision, for a container whose shape is not one of the accepted shapes. */
export class UnsupportedInputShapeError extends TypeError {
  readonly field: string;
  constructor(field: string, message: string) {
    super(message);
    this.name = "UnsupportedInputShapeError";
    this.field = field;
  }
}

// Native operations, captured once at module load and uncurried, so that a later change to Map.prototype, Set.prototype, Object,
// Reflect or globalThis.structuredClone cannot redirect them (a change made BEFORE this module loads is outside this boundary: G12-2).
// (One annotated-pure initializer, so a bundle that never uses the snapshot path can still drop it: the standalone honesty kit's
// pinned bytes stay unchanged.)
interface Natives {
  readonly mapSize: (m: unknown) => number; readonly mapForEach: (m: unknown, cb: (v: unknown, k: unknown) => void) => void;
  readonly mapGet: (m: unknown, k: unknown) => unknown; readonly mapSet: (m: unknown, k: unknown, v: unknown) => unknown;
  readonly setSize: (s: unknown) => number; readonly setForEach: (s: unknown, cb: (v: unknown) => void) => void; readonly setAdd: (s: unknown, v: unknown) => unknown;
  readonly hasOwn: (o: unknown, k: PropertyKey) => boolean; readonly getProto: (o: object) => unknown; readonly ownKeys: (o: object) => (string | symbol)[];
  readonly getOwnDesc: (o: object, k: PropertyKey) => PropertyDescriptor | undefined; readonly objectProto: object; readonly clone: ((v: unknown) => unknown) | undefined;
}
const NATIVE: Natives = /* @__PURE__ */ (() => {
  const call = Function.prototype.call;
  const u = (f: unknown): never => call.bind(f as (...a: unknown[]) => unknown) as never;
  return Object.freeze({
    mapSize: u(Object.getOwnPropertyDescriptor(Map.prototype, "size")!.get), mapForEach: u(Map.prototype.forEach),
    mapGet: u(Map.prototype.get), mapSet: u(Map.prototype.set),
    setSize: u(Object.getOwnPropertyDescriptor(Set.prototype, "size")!.get), setForEach: u(Set.prototype.forEach), setAdd: u(Set.prototype.add),
    hasOwn: u(Object.prototype.hasOwnProperty), getProto: Object.getPrototypeOf, ownKeys: Reflect.ownKeys, getOwnDesc: Object.getOwnPropertyDescriptor,
    objectProto: Object.prototype, clone: typeof globalThis.structuredClone === "function" ? globalThis.structuredClone : undefined,
  });
})();
const MAP_SIZE = (m: unknown): number => NATIVE.mapSize(m);
const MAP_FOR_EACH = (m: unknown, cb: (v: unknown, k: unknown) => void): void => NATIVE.mapForEach(m, cb);
const MAP_GET = (m: unknown, k: unknown): unknown => NATIVE.mapGet(m, k);
const MAP_SET = (m: unknown, k: unknown, v: unknown): unknown => NATIVE.mapSet(m, k, v);
const SET_SIZE = (s: unknown): number => NATIVE.setSize(s);
const SET_FOR_EACH = (s: unknown, cb: (v: unknown) => void): void => NATIVE.setForEach(s, cb);
const SET_ADD = (s: unknown, v: unknown): unknown => NATIVE.setAdd(s, v);
const HAS_OWN = (o: unknown, k: PropertyKey): boolean => NATIVE.hasOwn(o, k);

/** True only for an object with the [[MapData]] internal slot (any realm). Runs no caller code. */
function isGenuineMap(o: object): boolean {
  try { MAP_SIZE(o); return true; } catch { return false; }
}
/** True only for an object with the [[SetData]] internal slot (any realm). Runs no caller code. */
function isGenuineSet(o: object): boolean {
  try { SET_SIZE(o); return true; } catch { return false; }
}
/** The ORDINARY_DATA validation above. Any exception (a Proxy trap that throws, a revoked Proxy) is a refusal. */
function isValidatedOrdinaryData(o: object): boolean {
  const CLONE = NATIVE.clone;
  if (CLONE === undefined) return false;
  try {
    const p: unknown = NATIVE.getProto(o);
    if (p !== NATIVE.objectProto && p !== null) return false;
    for (const k of NATIVE.ownKeys(o)) {
      const d = NATIVE.getOwnDesc(o, k);
      if (d === undefined || !HAS_OWN(d, "value")) return false;
      const v: unknown = d.value;
      if ((typeof v === "object" && v !== null) || typeof v === "function") return false;
    }
    CLONE(o);
    return true;
  } catch {
    return false;
  }
}

/**
 * A Map container copied EAGERLY into a new Map, each value passed through `value` (GENUINE_MAP, read with the native forEach;
 * ORDINARY_DATA: a new empty Map). Any other object: UnsupportedInputShapeError naming `field`, before any of its functions runs.
 */
function copyMapOnce(m: unknown, value: (v: unknown) => unknown, field: string): unknown {
  if (!isObj(m)) return m;
  const inner: unknown = isGenuineMap(m) ? m : sealedMapContents(m);
  if (inner !== undefined) {
    const out = new Map<unknown, unknown>();
    MAP_FOR_EACH(inner, (v: unknown, k: unknown) => { MAP_SET(out, k, value(v)); });
    return out;
  }
  if (isValidatedOrdinaryData(m)) return new Map<unknown, unknown>();
  throw new UnsupportedInputShapeError(field, `${field}: unsupported container shape (not a genuine Map, not a validated ordinary data object); refused`);
}

/** A Set container copied EAGERLY into a new Set (GENUINE_SET with the native forEach; ORDINARY_DATA: empty). Else refused. */
function copySetOnce(s: unknown, field: string): unknown {
  if (!isObj(s)) return s;
  const inner: unknown = isGenuineSet(s) ? s : sealedSetContents(s);
  if (inner !== undefined) {
    const out = new Set<unknown>();
    SET_FOR_EACH(inner, (v: unknown) => { SET_ADD(out, v); });
    return out;
  }
  if (isValidatedOrdinaryData(s)) return new Set<unknown>();
  throw new UnsupportedInputShapeError(field, `${field}: unsupported container shape (not a genuine Set, not a validated ordinary data object); refused`);
}

/**
 * W1-REVOKE-NEG (Owner ruling: refuse it): the revocation set only. A genuine (or the registry's sealed) Set is copied as
 * before, and every shape copySetOnce refuses is still refused the same way (Proxy, accessors, duck-typed set, array).
 * The one change: a validated ORDINARY DATA object is no longer read as an empty set ("nothing revoked"). It becomes a frozen
 * null-prototype marker with no has(), which the verifiers report as REVOCATION_EVIDENCE_INVALID (fails closed, no throw).
 */
const INVALID_REVOCATION_SET: object = /* @__PURE__ */ Object.freeze(Object.create(null) as object);
function copyRevocationSetOnce(s: unknown): unknown {
  if (!isObj(s)) return s;
  const inner: unknown = isGenuineSet(s) ? s : sealedSetContents(s);
  if (inner !== undefined) {
    const out = new Set<unknown>();
    SET_FOR_EACH(inner, (v: unknown) => { SET_ADD(out, v); });
    return out;
  }
  if (isValidatedOrdinaryData(s)) return INVALID_REVOCATION_SET;
  throw new UnsupportedInputShapeError("trustAnchorBundle.revokedKeyIds", "trustAnchorBundle.revokedKeyIds: unsupported container shape (not a genuine Set, not a validated ordinary data object); refused");
}

/**
 * W1-REG-01b (Chair final directive A1, Option B; multi-signer path): read the revocation input ONCE and classify it without
 * throwing and without running caller code. undefined: MISSING (returned as undefined). A genuine (any realm) or sealed Set: copied
 * with the native forEach. Anything else (array, plain object, has-object, Proxy, accessor-bearing object, primitive): the INVALID
 * marker, which the verifiers report as REVOCATION_EVIDENCE_INVALID. Malformed data is never an empty set.
 */
export function classifyRevocationSetNoThrow(s: unknown): unknown {
  if (s === undefined) return undefined;
  if (!isObj(s)) return INVALID_REVOCATION_SET;
  let inner: unknown;
  try { inner = isGenuineSet(s) ? s : sealedSetContents(s); } catch { return INVALID_REVOCATION_SET; }
  if (inner === undefined) return INVALID_REVOCATION_SET;
  const out = new Set<unknown>();
  SET_FOR_EACH(inner, (v: unknown) => { SET_ADD(out, v); });
  return out;
}

/** W1-REG-01c: an authority-bearing field refused by the multi-signer snapshot, with its typed cause. */
export interface RefusedTrustField { readonly field: string; readonly cause: string }
/** W1-REG-01c: the multi-signer trust snapshot and the fields it refused. */
export interface MultiSignerTrustSnapshot { readonly bundle: TrustAnchorBundle; readonly refused: readonly RefusedTrustField[] }

/**
 * W1-REG-01c (Chair final directive A3): the multi-signer path's ONE snapshot of every authority-bearing trust input, read once at
 * entry and used for every signer. authorizedIssuers: each key id record copied (copyArrayOnce / copyKeyIdRecord); publicKeysByKeyId:
 * a new Map with each key's bytes copied (copyMapOnce / ownBytes, the strict shapes of Chair ruling 3); revokedKeyIds: the non-throwing
 * classifier above. It NEVER throws: a refused authorizedIssuers or publicKeysByKeyId becomes an EMPTY container (nobody authorized,
 * no key, so it can only deny) and is listed in `refused` with its cause, which the verifier reports as an authorization failure. A
 * refused revocation set is the INVALID marker, never an empty set. A bundle whose own field read throws (a getter) is refused whole.
 */
export function snapshotTrustAnchorBundleNoThrow(b: TrustAnchorBundle): MultiSignerTrustSnapshot {
  const refused: RefusedTrustField[] = [];
  const why = (e: unknown): string => (e instanceof UnsupportedInputShapeError ? `${e.name}: ${e.message}` : e instanceof Error ? `${e.name}: ${e.message}` : String(e));
  if (!isObj(b)) {
    refused.push({ field: "trustAnchorBundle", cause: "not an object" });
    return Object.freeze({ bundle: Object.freeze({ authorizedIssuers: Object.freeze([]), publicKeysByKeyId: new Map(), revokedKeyIds: INVALID_REVOCATION_SET }) as unknown as TrustAnchorBundle, refused: Object.freeze(refused) });
  }
  let bundle: TrustAnchorBundle;
  try {
    bundle = presentOnce(b, BUNDLE_KEYS, (k, v) => {
      if (k === "authorizedIssuers") {
        try {
          const c = copyArrayOnce(v, copyKeyIdRecord);
          if (Array.isArray(c)) return c;
          refused.push({ field: "trustAnchorBundle.authorizedIssuers", cause: "not an array" });
        } catch (e) { refused.push({ field: "trustAnchorBundle.authorizedIssuers", cause: why(e) }); }
        return Object.freeze([]);
      }
      if (k === "publicKeysByKeyId") {
        try {
          const c = copyMapOnce(v, ownBytes, "trustAnchorBundle.publicKeysByKeyId");
          if (isObj(c) && isGenuineMap(c)) return c;
          refused.push({ field: "trustAnchorBundle.publicKeysByKeyId", cause: "not a key map" });
        } catch (e) { refused.push({ field: "trustAnchorBundle.publicKeysByKeyId", cause: why(e) }); }
        return new Map<unknown, unknown>();
      }
      if (k === "revokedKeyIds") return classifyRevocationSetNoThrow(v);
      return v;
    });
  } catch (e) {
    refused.push({ field: "trustAnchorBundle", cause: why(e) });
    bundle = Object.freeze({ authorizedIssuers: Object.freeze([]), publicKeysByKeyId: new Map(), revokedKeyIds: INVALID_REVOCATION_SET }) as unknown as TrustAnchorBundle;
  }
  if (!("authorizedIssuers" in bundle)) {
    refused.push({ field: "trustAnchorBundle.authorizedIssuers", cause: "absent" });
    bundle = Object.freeze({ ...(bundle as object), authorizedIssuers: Object.freeze([]) }) as unknown as TrustAnchorBundle;
  }
  if (!("publicKeysByKeyId" in bundle)) {
    refused.push({ field: "trustAnchorBundle.publicKeysByKeyId", cause: "absent" });
    bundle = Object.freeze({ ...(bundle as object), publicKeysByKeyId: new Map() }) as unknown as TrustAnchorBundle;
  }
  return Object.freeze({ bundle, refused: Object.freeze(refused) });
}

const BUNDLE_KEYS = /* @__PURE__ */ Object.freeze(["bundleVersion", "authorizedIssuers", "publicKeysByKeyId", "revokedKeyIds", "signatureScheme", "envelope", "serialization", "hash"] as const);
/**
 * A frozen copy of a trust-anchor bundle, each field read once (presence preserved). GREEN-12: independently owned below the top
 * level: `authorizedIssuers` (each key id record copied), `publicKeysByKeyId` (a new Map, each key's bytes copied) and
 * `revokedKeyIds` (a new Set).
 */
export function snapshotTrustAnchorBundle(b: TrustAnchorBundle): TrustAnchorBundle {
  if (typeof b !== "object" || b === null) return b;
  return presentOnce(b, BUNDLE_KEYS, (k, v) =>
    k === "authorizedIssuers" ? copyArrayOnce(v, copyKeyIdRecord)
      : k === "publicKeysByKeyId" ? copyMapOnce(v, ownBytes, "trustAnchorBundle.publicKeysByKeyId")
        // W1 A2 (Chair ruling, Owner approval): malformed revocation evidence is classified without throwing and without caller code;
        // it becomes the INVALID marker (REVOCATION_EVIDENCE_INVALID), never an empty set. Strict shapes are unchanged; only the failure
        // representation at the public verification boundary changes. Non-objects pass through as before.
        : k === "revokedKeyIds" ? (isObj(v) ? classifyRevocationSetNoThrow(v) : v) : v) as TrustAnchorBundle;
}

const CONTEXT_KEYS = /* @__PURE__ */ Object.freeze(["currentTimestamp", "coseTagPolicy", "replayConsumption", "lastSeenCounterByKeyId", "lastSeenTimestampByKeyId",
  "replayTracker", "replayMode", "chainMode", "trustedPrevChainHeadHash", "mlDsaVerifier"] as const);
/**
 * A frozen copy of a verification context, each field read once; undefined stays undefined. GREEN-12: the counter and timestamp
 * maps are new Maps and `trustedPrevChainHeadHash` new bytes. The replay tracker and the ML-DSA verifier stay referenced
 * (behaviour, not data; the gate pins its own tracker, Item 2).
 */
export function snapshotVerificationContext(c: VerificationContext | undefined): VerificationContext | undefined {
  if (typeof c !== "object" || c === null) return c;
  // mlDsaVerifier is read as before (MlDsaVerificationContext): the public type no longer names it, the runtime still does.
  return presentOnce(c as MlDsaVerificationContext, CONTEXT_KEYS, (k, v) =>
    k === "lastSeenCounterByKeyId" || k === "lastSeenTimestampByKeyId" ? copyMapOnce(v, (x) => x, `verificationContext.${k}`)
      : k === "trustedPrevChainHeadHash" ? ownBytes(v) : v);
}

/** GREEN-12: a counter map (lastSeenCounterByKeyId) copied once into a new Map. */
export function snapshotCounterMap<M>(m: M): M {
  return copyMapOnce(m, (v) => v, "lastSeenCounterByKeyId") as M;
}

/** GREEN-12: a past-observation set copied once into a new Set. */
export function snapshotObservationSet<S>(s: S): S {
  return copySetOnce(s, "pastObservations") as S;
}

/**
 * CONTINUOUS-1 Phase 3 / CONTINUOUS-2 Phase 3: the one registry entry for `bundleVersion`, read EAGERLY from an accepted container:
 * GENUINE_MAP (one call of the NATIVE Map.prototype.get captured at load; an own `get` on the object is never called),
 * ORDINARY_DATA (no entry). A non-object is read as before (`entries.get`), so a missing container fails exactly as before. Any
 * other object: UnsupportedInputShapeError, before any of its functions runs.
 */
function readRegistryEntryOnce(entries: unknown, bundleVersion: unknown): unknown {
  if (!isObj(entries)) return (entries as { get: (k: unknown) => unknown }).get(bundleVersion);
  if (isGenuineMap(entries)) return MAP_GET(entries, bundleVersion);
  const sealed = sealedMapContents(entries);
  if (sealed !== undefined) return MAP_GET(sealed, bundleVersion);
  if (isValidatedOrdinaryData(entries)) return undefined;
  throw new UnsupportedInputShapeError("registry.entries", "registry.entries: unsupported container shape (not a genuine Map, not a validated ordinary data object); refused");
}

/**
 * GREEN-12 Item 3: an independently owned copy of the ONE registry entry a verification uses (`bundleVersion`), read once, depth
 * first in field order: `registryVersion`, `entries.get(bundleVersion)` (one call), then the entry's `bundle` (deep, as
 * snapshotTrustAnchorBundle), `nodes` and `edges` (each record copied), `rootIssuerId`, `rootKeyVersion`. The result is a frozen
 * registry whose `entries` is a new Map holding only that entry (none when the caller's registry has none, so every lookup fails
 * exactly as before). P7, P8 and P9 read no other entry. A non-object registry, or an entry that is not an object, is passed through
 * unchanged. The registry is still NOT authenticated (AWAITING-U2).
 */
export function snapshotRegistryEntry<R>(registry: R, bundleVersion: unknown): R {
  if (!isObj(registry)) return registry;
  const { registryVersion, entries } = registry as Record<string, unknown>;
  const e = readRegistryEntryOnce(entries, bundleVersion);
  const copied = new Map<unknown, unknown>();
  if (e !== undefined) {
    if (!isObj(e)) copied.set(bundleVersion, e);
    else {
      const src = e as Record<string, unknown>;
      const bundle = snapshotTrustAnchorBundle(src["bundle"] as TrustAnchorBundle);
      const nodes = copyArrayOnce(src["nodes"], copyRecord);
      const edges = copyArrayOnce(src["edges"], copyRecord);
      const rootIssuerId = src["rootIssuerId"];
      const rootKeyVersion = src["rootKeyVersion"];
      copied.set(bundleVersion, Object.freeze({ bundle, nodes, edges, rootIssuerId, rootKeyVersion }));
    }
  }
  return Object.freeze({ registryVersion, entries: copied }) as unknown as R;
}

/**
 * A frozen copy of a replay-adjudication input, each field read once, with the signer key id copied by readKeyIdOnce. GREEN-12:
 * the registry entry for `bundleVersion`, the past-observation Set and the counter Map are independently owned copies.
 */
export function snapshotAdjudicationInput<T extends { readonly signerKeyId: KeyId }>(input: T): T {
  const { attestationHash, signerKeyId, nonceHex, counter, registry, bundleVersion, pastObservations, lastSeenCounterByKeyId, verifierComposite } =
    input as unknown as Record<string, unknown>;
  const has = (k: string): boolean => k in input;
  return Object.freeze({
    attestationHash, signerKeyId: readKeyIdOnce(signerKeyId as KeyId), nonceHex, counter, registry: snapshotRegistryEntry(registry, bundleVersion), bundleVersion,
    ...(has("pastObservations") ? { pastObservations: copySetOnce(pastObservations, "pastObservations") } : {}),
    ...(has("lastSeenCounterByKeyId") ? { lastSeenCounterByKeyId: copyMapOnce(lastSeenCounterByKeyId, (v) => v, "lastSeenCounterByKeyId") } : {}),
    ...(has("verifierComposite") ? { verifierComposite } : {}),
  }) as unknown as T;
}

/**
 * Binds a request's separately supplied bundle version (used for registry lineage and adjudication) to the bundle the signature
 * is checked against: both must be the same safe integer (===). Throws IdentityBindingError BUNDLE_VERSION_MISMATCH otherwise.
 */
export function bindRequestBundleVersion(requestBundleVersion: unknown, checkedBundleVersion: unknown): number {
  // GREEN-12 Item 4: the shared domain (before: any safe integer, negative included)
  if (!isVersionInRange(requestBundleVersion) || requestBundleVersion !== checkedBundleVersion) {
    throw new IdentityBindingError("BUNDLE_VERSION_MISMATCH", "bundleVersion",
      `request bundleVersion ${show(requestBundleVersion)} is not the checked trust-anchor bundle's bundleVersion ${show(checkedBundleVersion)}`);
  }
  return requestBundleVersion;
}
