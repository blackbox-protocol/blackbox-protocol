// SPDX-License-Identifier: Apache-2.0
// Trust-anchor bundle registry runtime.
//
// Local, in-memory, immutable registry over a fixed set of version-pinned
// trust-anchor bundles. Pure functions; no persistence; no networking;
// no runtime negotiation; no fallback bundle selection; no federation.
//
// The registry is the canonical local lookup surface for orchestration +
// external-verifier code paths. Each bundle MUST be supplied at build time
// (registry construction is the only entry point) and is sealed thereafter.
// Operational distribution of bundles is explicitly deferred (no remote
// fetch, no live synchronization, no API exposure).

import type { KeyId, TrustAnchorBundle } from "./types.ts";
import { serializeKeyId } from "./types.ts";
import {
  isWellFormedAuthorityNode,
  resolveAuthorityLineage,
  sameAuthorityRecord,
  topologyKeyId,
} from "./topology.ts";
import type {
  AuthorityLineageEdge,
  IssuerAuthorityNode,
  TopologyResolutionResult,
} from "./topology.ts";

export interface RegistryEntry {
  readonly bundle: TrustAnchorBundle;
  readonly nodes: readonly IssuerAuthorityNode[];
  readonly edges: readonly AuthorityLineageEdge[];
  readonly rootIssuerId: string;
  readonly rootKeyVersion: number;
}

export interface TrustAnchorRegistry {
  readonly registryVersion: 1;
  readonly entries: ReadonlyMap<number, RegistryEntry>;
}

export class TrustAnchorRegistryError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TrustAnchorRegistryError";
  }
}

// Sealed collections (GREEN-2, blind-review defect on #4). They are NOT Map or Set subclasses: the data sits in a private field,
// so the built-in Map.prototype / Set.prototype methods called on them (Map.prototype.get.call(x, k), Set.prototype.add.call(...))
// throw a TypeError (incompatible receiver) instead of reading or changing the registry's own collections. They offer the
// ReadonlyMap / ReadonlySet reads; set / add / delete / clear exist only to throw. The objects themselves are frozen.
// CONTINUOUS-3 Phase 1 (C2-CHAIR-A): the internal Map / Set is touched ONLY through native operations captured at load (REG_NATIVE,
// below), never through the live Map.prototype / Set.prototype, so a method patched after load is never called with the internal
// collection as its receiver; reads iterate a copy taken with the native forEach, and every value leaves through `#copy`.
const SEALED = "the trust-anchor registry is sealed";

class SealedMap<K, V> implements ReadonlyMap<K, V> {
  readonly #m: Map<K, V>;
  readonly #copy: (v: V) => V;
  constructor(from: Iterable<readonly [K, V]>, copy: (v: V) => V = (v) => v) {
    this.#copy = copy;
    const m: Map<K, V> = new REG_NATIVE.MapCtor();
    for (const [k, v] of from) REG_NATIVE.mapSet(m, k, copy(v));
    this.#m = m;
    Object.freeze(this);
  }
  /**
   * The [key, value] pairs, read with the native forEach into a fresh array, each value passed through `#copy` as it is read: no
   * array or iterator that caller code could observe (a patched array iterator, for example) ever holds a stored value.
   */
  #pairs(): [K, V][] {
    const out: [K, V][] = [];
    const copy = this.#copy;
    REG_NATIVE.mapForEach(this.#m, (v: unknown, k: unknown) => { out[out.length] = [k as K, copy(v as V)]; });
    return out;
  }
  /** The keys, read with the native forEach into a fresh array. */
  #keyList(): K[] {
    const out: K[] = [];
    REG_NATIVE.mapForEach(this.#m, (_v: unknown, k: unknown) => { out[out.length] = k as K; });
    return out;
  }
  get size(): number { return REG_NATIVE.mapSize(this.#m); }
  get(key: K): V | undefined { const v = REG_NATIVE.mapGet(this.#m, key) as V | undefined; return v === undefined ? undefined : this.#copy(v); }
  has(key: K): boolean { return REG_NATIVE.mapHas(this.#m, key); }
  *keys(): MapIterator<K> { for (const k of this.#keyList()) yield k; }
  *values(): MapIterator<V> { for (const [, v] of this.#pairs()) yield v; }
  *entries(): MapIterator<[K, V]> { for (const [k, v] of this.#pairs()) yield [k, v]; }
  [Symbol.iterator](): MapIterator<[K, V]> { return this.entries(); }
  forEach(cb: (value: V, key: K, map: ReadonlyMap<K, V>) => void, thisArg?: unknown): void {
    for (const [k, v] of this.entries()) cb.call(thisArg, v, k, this);
  }
  get [Symbol.toStringTag](): string { return "SealedMap"; }
  /**
   * CONTINUOUS-2 Phase 3 / CONTINUOUS-3 Phase 1 (C2-CHAIR-A): for a SealedMap of this module (brand: this class's private field), a
   * DETACHED copy of its contents: a new genuine Map, each value passed through this map's own value copy (`#copy`; for a bundle's key
   * map, fresh key bytes), built with native operations captured at load. The internal Map and its values never leave the module.
   * Else undefined. Runs no caller code.
   */
  static contentsOf(o: unknown): Map<unknown, unknown> | undefined {
    if (typeof o !== "object" || o === null || !(#m in o)) return undefined;
    const src = o as unknown as SealedMap<unknown, unknown>;
    const copy = src.#copy;
    const out: Map<unknown, unknown> = new REG_NATIVE.MapCtor();
    REG_NATIVE.mapForEach(src.#m, (v: unknown, k: unknown) => { REG_NATIVE.mapSet(out, k, copy(v)); });
    return out;
  }
  set(_k: K, _v: V): never { throw new TypeError(SEALED); }
  delete(_k: K): never { throw new TypeError(SEALED); }
  clear(): never { throw new TypeError(SEALED); }
}

class SealedSet<T> implements ReadonlySet<T> {
  readonly #s: Set<T>;
  constructor(from: Iterable<T>) {
    const s: Set<T> = new REG_NATIVE.SetCtor();
    for (const v of from) REG_NATIVE.setAdd(s, v);
    this.#s = s;
    Object.freeze(this);
  }
  /** The members, read with the native forEach into a fresh array. */
  #members(): T[] {
    const out: T[] = [];
    REG_NATIVE.setForEach(this.#s, (v: unknown) => { out[out.length] = v as T; });
    return out;
  }
  get size(): number { return REG_NATIVE.setSize(this.#s); }
  has(value: T): boolean { return REG_NATIVE.setHas(this.#s, value); }
  *keys(): SetIterator<T> { for (const v of this.#members()) yield v; }
  *values(): SetIterator<T> { for (const v of this.#members()) yield v; }
  *entries(): SetIterator<[T, T]> { for (const v of this.#members()) yield [v, v]; }
  [Symbol.iterator](): SetIterator<T> { return this.values(); }
  forEach(cb: (value: T, value2: T, set: ReadonlySet<T>) => void, thisArg?: unknown): void {
    for (const v of this.#members()) cb.call(thisArg, v, v, this);
  }
  get [Symbol.toStringTag](): string { return "SealedSet"; }
  /**
   * CONTINUOUS-2 Phase 3 / CONTINUOUS-3 Phase 1 (C2-CHAIR-A): for a SealedSet of this module (brand: this class's private field), a
   * DETACHED copy of its contents (a new genuine Set built with native operations captured at load; the members are strings). The
   * internal Set never leaves the module. Else undefined. Runs no caller code.
   */
  static contentsOf(o: unknown): Set<unknown> | undefined {
    if (typeof o !== "object" || o === null || !(#s in o)) return undefined;
    const out: Set<unknown> = new REG_NATIVE.SetCtor();
    REG_NATIVE.setForEach((o as unknown as SealedSet<unknown>).#s, (v: unknown) => { REG_NATIVE.setAdd(out, v); });
    return out;
  }
  add(_v: T): never { throw new TypeError(SEALED); }
  delete(_v: T): never { throw new TypeError(SEALED); }
  clear(): never { throw new TypeError(SEALED); }
}

// CONTINUOUS-3 Phase 1 (C2-CHAIR-A): native operations captured once at module load and uncurried, used to build the detached copies
// handed out by contentsOf and the key-byte copies handed out by every read. A later change to Map.prototype, Set.prototype,
// %TypedArray%.prototype (its iterator, `constructor`, species) or the global constructors cannot run caller code with a registry-
// internal object as its receiver (a change made BEFORE this module loads is outside this boundary: G12-2). The byte copy reads the
// stored bytes only through the native length getter and %TypedArray%.prototype.set, which consult no property of the stored array.
// (One annotated-pure initializer, so a bundle that never uses the registry can still drop it.)
interface RegNatives {
  readonly MapCtor: MapConstructor; readonly SetCtor: SetConstructor; readonly U8: Uint8ArrayConstructor;
  readonly mapForEach: (m: unknown, cb: (v: unknown, k: unknown) => void) => void; readonly mapSet: (m: unknown, k: unknown, v: unknown) => unknown;
  readonly mapGet: (m: unknown, k: unknown) => unknown; readonly mapHas: (m: unknown, k: unknown) => boolean; readonly mapSize: (m: unknown) => number;
  readonly setForEach: (s: unknown, cb: (v: unknown) => void) => void; readonly setAdd: (s: unknown, v: unknown) => unknown;
  readonly setHas: (s: unknown, v: unknown) => boolean; readonly setSize: (s: unknown) => number;
  readonly taLength: (a: unknown) => number; readonly taSet: (target: unknown, source: unknown) => void;
}
const REG_NATIVE: RegNatives = /* @__PURE__ */ (() => {
  const call = Function.prototype.call;
  const u = (f: unknown): never => call.bind(f as (...a: unknown[]) => unknown) as never;
  const ta = Object.getPrototypeOf(Uint8Array.prototype) as object;
  return Object.freeze({
    MapCtor: Map, SetCtor: Set, U8: Uint8Array,
    mapForEach: u(Map.prototype.forEach), mapSet: u(Map.prototype.set), setForEach: u(Set.prototype.forEach), setAdd: u(Set.prototype.add),
    mapGet: u(Map.prototype.get), mapHas: u(Map.prototype.has), mapSize: u(Object.getOwnPropertyDescriptor(Map.prototype, "size")!.get),
    setHas: u(Set.prototype.has), setSize: u(Object.getOwnPropertyDescriptor(Set.prototype, "size")!.get),
    taLength: u(Object.getOwnPropertyDescriptor(ta, "length")!.get), taSet: u((ta as { set: unknown }).set),
  });
})();
/** CONTINUOUS-3 Phase 1: fresh bytes equal to a stored key's bytes (a new Uint8Array of this realm). Runs no caller code. */
function copyStoredBytes(v: Uint8Array): Uint8Array {
  const out = new REG_NATIVE.U8(REG_NATIVE.taLength(v));
  REG_NATIVE.taSet(out, v);
  return out;
}

// CONTINUOUS-2 Phase 3 (C1-CHAIR-C): the strict snapshot path (identity-binding.ts) accepts this module's sealed collections as the
// library-built containers they are, by their private-field brand, which no other object can carry (a Proxy, a subclass instance
// built elsewhere, a copied shape: none has the field). CONTINUOUS-3 Phase 1: what it receives is a detached copy (above), never the
// sealed object's internal collection, so nothing that consumer or any later one does with it can reach the registry; the sealed
// object's own methods are never called either. Captured at module load.
const SEALED_MAP_CONTENTS = /* @__PURE__ */ (() => SealedMap.contentsOf)();
const SEALED_SET_CONTENTS = /* @__PURE__ */ (() => SealedSet.contentsOf)();
/**
 * CONTINUOUS-3 Phase 1: for a SealedMap built by this module, a new genuine Map holding a detached copy of its contents (key bytes
 * copied), or undefined for anything else. Changing the result changes nothing in the registry.
 */
export function sealedMapContents(o: unknown): ReadonlyMap<unknown, unknown> | undefined {
  return SEALED_MAP_CONTENTS(o);
}
/**
 * CONTINUOUS-3 Phase 1: for a SealedSet built by this module, a new genuine Set holding a copy of its members, or undefined for
 * anything else. Changing the result changes nothing in the registry.
 */
export function sealedSetContents(o: unknown): ReadonlySet<unknown> | undefined {
  return SEALED_SET_CONTENTS(o);
}

function sealBundle(b: TrustAnchorBundle): TrustAnchorBundle {
  // Key bytes: a typed array cannot be frozen, so every read hands out a fresh copy; the registry's bytes stay as built.
  // CONTINUOUS-3 Phase 1: every read's copy (get, values, entries, forEach, contentsOf) is made by copyStoredBytes, with captured
  // native operations, so no caller code receives the stored bytes as a receiver while they are copied.
  const keys = b.publicKeysByKeyId === undefined ? undefined
    : new SealedMap<string, Uint8Array>([...b.publicKeysByKeyId].map(([k, v]) => [k, Uint8Array.from(v)] as const), copyStoredBytes);
  const revoked = b.revokedKeyIds === undefined ? undefined : new SealedSet<string>(b.revokedKeyIds);
  return Object.freeze({
    ...b,
    authorizedIssuers: Object.freeze(b.authorizedIssuers.map((k) => Object.freeze({ ...k }))),
    ...(keys !== undefined ? { publicKeysByKeyId: keys } : {}),
    ...(revoked !== undefined ? { revokedKeyIds: revoked } : {}),
  });
}

/**
 * Builds the registry. Every entry is copied: the nodes, edges and bundle (including its key map and revocation set) the caller passed in
 * can be changed afterwards without reaching the registry, and nothing the registry hands out can be changed. Registry construction is
 * the only entry point; there is no way to add, replace or remove a bundle later.
 */
export function buildTrustAnchorRegistry(
  entries: readonly RegistryEntry[],
): TrustAnchorRegistry {
  const byVersion = new Map<number, RegistryEntry>();
  for (const entry of entries) {
    if (byVersion.has(entry.bundle.bundleVersion)) {
      throw new TrustAnchorRegistryError(
        `duplicate bundleVersion ${String(entry.bundle.bundleVersion)} in registry`,
      );
    }
    byVersion.set(entry.bundle.bundleVersion, Object.freeze({
      bundle: sealBundle(entry.bundle),
      nodes: Object.freeze(entry.nodes.map((n) => Object.freeze({ ...n }))),
      edges: Object.freeze(entry.edges.map((e) => Object.freeze({ ...e }))),
      rootIssuerId: entry.rootIssuerId,
      rootKeyVersion: entry.rootKeyVersion,
    }));
  }
  return Object.freeze({
    registryVersion: 1 as const,
    entries: new SealedMap<number, RegistryEntry>(byVersion),
  });
}

export function lookupBundle(
  registry: TrustAnchorRegistry,
  bundleVersion: number,
): RegistryEntry | undefined {
  return registry.entries.get(bundleVersion);
}

/**
 * RAW registry record lookup: returns the IssuerAuthorityNode recorded for the given keyId inside the given bundleVersion, or
 * undefined if the bundle is absent, the node is absent or malformed, or two different records describe the key.
 * CONTRACT: raw registry record; NOT an authorization decision; does not apply the revocation set (a node returned with
 * `status: "ACTIVE"` may be listed in the bundle's `revokedKeyIds`); never use `.status` to authorize. Decide with
 * `registryRevocationState` (only NOT_REVOKED allows) or read the effective status from `resolveReplayAuthority`.
 * Does not throw on miss.
 */
export function resolveAuthority(
  registry: TrustAnchorRegistry,
  bundleVersion: number,
  keyId: KeyId,
): IssuerAuthorityNode | undefined {
  const entry = registry.entries.get(bundleVersion);
  if (entry === undefined) return undefined;
  const target = topologyKeyId(keyId.issuerId, keyId.keyVersion);
  // GREEN-6: a key id described by two DIFFERENT records is ambiguous and yields no authority (never "the first one in the input");
  // identical duplicates are one record; a malformed record is never an authority.
  let found: IssuerAuthorityNode | undefined;
  for (const node of entry.nodes) {
    if (!isWellFormedAuthorityNode(node)) continue;
    if (topologyKeyId(node.issuerId, node.keyVersion) !== target) continue;
    if (found === undefined) found = node;
    else if (!sameAuthorityRecord(found, node)) return undefined;
  }
  return found;
}

/**
 * Validates the topology graph stored under the given bundleVersion. Returns
 * the canonical TopologyResolutionResult. Throws TrustAnchorRegistryError
 * only if the bundleVersion is absent from the registry — topology failures
 * (revoked hops, cycles, orphans, mismatched versions) surface as the result's
 * `outcome: "FAILED"` + populated `failureCodes` and are NOT thrown.
 */
export function validateTopology(
  registry: TrustAnchorRegistry,
  bundleVersion: number,
): TopologyResolutionResult {
  const entry = registry.entries.get(bundleVersion);
  if (entry === undefined) {
    throw new TrustAnchorRegistryError(
      `bundleVersion ${String(bundleVersion)} not present in registry`,
    );
  }
  return resolveAuthorityLineage({
    bundleVersion: entry.bundle.bundleVersion,
    rootIssuerId: entry.rootIssuerId,
    rootKeyVersion: entry.rootKeyVersion,
    nodes: entry.nodes,
    edges: entry.edges,
  });
}

/**
 * Pure-derivation listing — returns the bundleVersions present in the
 * registry in canonical ascending order. Stable across calls.
 */
export function listBundleVersions(
  registry: TrustAnchorRegistry,
): readonly number[] {
  return [...registry.entries.keys()].sort((a, b) => a - b);
}

/**
 * Pure-derivation check — returns true iff the given keyId is reachable
 * from the bundle's root under a successful topology resolution. False on
 * registry miss, FAILED resolution, or keyId not found in traversal order.
 *
 * Used by orchestration to gate authority inheritance per attestation.
 */
export function isAuthorityValid(
  registry: TrustAnchorRegistry,
  bundleVersion: number,
  keyId: KeyId,
): boolean {
  // GREEN-9: the registry-revocation decision is made by registryRevocationState only; every state but NOT_REVOKED
  // (no entry, no revocation evidence, no single usable record, revoked) refuses authority.
  if (registryRevocationState(registry, bundleVersion, keyId) !== "NOT_REVOKED") return false;
  const target = serializeKeyId(keyId);
  const resolution = validateTopology(registry, bundleVersion);
  if (resolution.outcome !== "RESOLVED") return false;
  for (const visited of resolution.traversalOrder) {
    if (visited === target) return true;
  }
  return false;
}

/**
 * GREEN-9: the explicit registry-revocation state of one key under one bundle version. This is the ONLY registry-revocation
 * decision point; `isAuthorityValid` (P6), `adjudicateReplayAttempt` / `resolveReplayAuthority` (P7, P9) and
 * `runExternalVerificationContract` (P8) all decide through it, and only `NOT_REVOKED` may allow registry-backed authority.
 * States, checked in this order (the first that applies wins):
 * - `NO_ENTRY`: the registry has no entry for `bundleVersion`.
 * - `NO_EVIDENCE`: the entry exists but its bundle carries no revocation set (`revokedKeyIds` undefined). An explicit EMPTY
 *   set is evidence ("nothing revoked") and does not give this state.
 * - `REVOKED`: the key id is in the entry bundle's revocation set, or a well-formed node record for it says REVOKED (either
 *   one is enough; a node that says ACTIVE while the set lists the key resolves to REVOKED).
 * - `NO_RECORD`: the entry has no single well-formed, unambiguous node for the key (absent, malformed, or two different
 *   records for the same key id).
 * - `NOT_REVOKED`: one well-formed ACTIVE record, the revocation set is present and does not list the key.
 * Exact string identity (`issuerId:keyVersion`); no normalisation. Pure; does not throw.
 * The registry's contents are caller-supplied and trusted as supplied: this function does not authenticate where they came from.
 */
export type RegistryRevocationState = "REVOKED" | "NOT_REVOKED" | "NO_EVIDENCE" | "NO_ENTRY" | "NO_RECORD";

export function registryRevocationState(
  registry: TrustAnchorRegistry,
  bundleVersion: number,
  keyId: KeyId,
): RegistryRevocationState {
  const entry = registry.entries.get(bundleVersion);
  if (entry === undefined) return "NO_ENTRY";
  const revoked = entry.bundle.revokedKeyIds;
  if (revoked === undefined) return "NO_EVIDENCE";
  const target = serializeKeyId(keyId);
  if (revoked.has(target)) return "REVOKED";
  for (const node of entry.nodes) {
    if (isWellFormedAuthorityNode(node) && topologyKeyId(node.issuerId, node.keyVersion) === target && node.status === "REVOKED") return "REVOKED";
  }
  if (resolveAuthority(registry, bundleVersion, keyId) === undefined) return "NO_RECORD";
  return "NOT_REVOKED";
}

/**
 * GREEN-10 Item 3 (R9, FAIL-CLOSED APPROVED; items\3-R9-design.md): the SIGNER-RELEVANT lineage of one key under one bundle
 * version: the signer's own chain of authority records up to the entry's root, walked upward over EVERY parent edge (all
 * ancestors are on the chain). RESOLVED only when every key on that chain has exactly one well-formed record (no malformed
 * record for it), that record is ACTIVE, of the entry's bundle version and not in the entry bundle's revocation set (which must
 * be present), every edge into a chain key is of the entry's bundle version, every non-root chain key has a parent, and no key
 * repeats on a path (no cycle). Defects OFF the signer's chain are not looked at (no collateral denial).
 * This is a separately computed fact: it is NOT the whole-registry `validateTopology` outcome and never replaces it.
 * Pure; does not throw (a missing entry gives FAILED). The registry is caller-supplied and NOT authenticated here (AWAITING-U2).
 */
export type SignerLineageFailureCode =
  | "SIGNER_CHAIN_HOP_MISSING"
  | "SIGNER_CHAIN_HOP_MALFORMED"
  | "SIGNER_CHAIN_HOP_AMBIGUOUS"
  | "SIGNER_CHAIN_HOP_REVOKED"
  | "SIGNER_CHAIN_REVOCATION_EVIDENCE_MISSING"
  | "SIGNER_CHAIN_BUNDLE_VERSION_MISMATCH"
  | "SIGNER_NOT_REACHABLE"
  | "SIGNER_CHAIN_CYCLE";

/** Canonical emission order of SignerLineageFailureCode (each code at most once). */
// (/* @__PURE__ */: the bundlers may drop it when unused, so bundles that do not use it, such as the referee kit file whose bytes
// are pinned, stay byte-identical.)
export const SIGNER_LINEAGE_FAILURE_CODES: readonly SignerLineageFailureCode[] = /* @__PURE__ */ Object.freeze([
  "SIGNER_CHAIN_HOP_MISSING",
  "SIGNER_CHAIN_HOP_MALFORMED",
  "SIGNER_CHAIN_HOP_AMBIGUOUS",
  "SIGNER_CHAIN_HOP_REVOKED",
  "SIGNER_CHAIN_REVOCATION_EVIDENCE_MISSING",
  "SIGNER_CHAIN_BUNDLE_VERSION_MISMATCH",
  "SIGNER_NOT_REACHABLE",
  "SIGNER_CHAIN_CYCLE",
] as SignerLineageFailureCode[]);

export interface SignerLineageResult {
  readonly outcome: "RESOLVED" | "FAILED";
  readonly chain: readonly string[];
  readonly failureCodes: readonly SignerLineageFailureCode[];
}

export function resolveSignerLineage(
  registry: TrustAnchorRegistry,
  bundleVersion: number,
  signerKeyId: KeyId,
): SignerLineageResult {
  const entry = registry.entries.get(bundleVersion);
  if (entry === undefined) {
    return Object.freeze({ outcome: "FAILED", chain: Object.freeze([]), failureCodes: Object.freeze(["SIGNER_CHAIN_HOP_MISSING"] as SignerLineageFailureCode[]) });
  }
  const seen = new Set<SignerLineageFailureCode>();
  const records = new Map<string, IssuerAuthorityNode>();
  const ambiguous = new Set<string>();
  const malformed = new Set<string>();
  for (const raw of entry.nodes as readonly unknown[]) {
    if (isWellFormedAuthorityNode(raw)) {
      const k = topologyKeyId(raw.issuerId, raw.keyVersion);
      const prev = records.get(k);
      if (prev === undefined) records.set(k, raw);
      else if (!sameAuthorityRecord(prev, raw)) ambiguous.add(k);
      continue;
    }
    // A record that names a key id (string issuer id, integer key version) but is not well-formed marks that key id malformed.
    if (typeof raw === "object" && raw !== null) {
      const o = raw as Record<string, unknown>;
      if (typeof o["issuerId"] === "string" && typeof o["keyVersion"] === "number" && Number.isInteger(o["keyVersion"])) {
        malformed.add(topologyKeyId(o["issuerId"] as string, o["keyVersion"] as number));
      }
    }
  }
  const parents = new Map<string, string[]>();
  const foreignEdgeInto = new Set<string>();
  for (const e of entry.edges) {
    const child = topologyKeyId(e.childIssuerId, e.childKeyVersion);
    if (e.bundleVersion !== entry.bundle.bundleVersion) { foreignEdgeInto.add(child); continue; }
    const list = parents.get(child) ?? [];
    list.push(topologyKeyId(e.parentIssuerId, e.parentKeyVersion));
    parents.set(child, list);
  }
  const root = topologyKeyId(entry.rootIssuerId, entry.rootKeyVersion);
  // (named revokedSet, not revoked: the GREEN-9 planted-bug mapping's q2 search text must stay unique in this file)
  const revokedSet = entry.bundle.revokedKeyIds;
  const chain: string[] = [];
  const visited = new Set<string>();
  const onPath = new Set<string>();
  const visit = (k: string): void => {
    if (onPath.has(k)) { seen.add("SIGNER_CHAIN_CYCLE"); return; }
    if (visited.has(k)) return;
    visited.add(k);
    onPath.add(k);
    chain.push(k);
    const rec = records.get(k);
    if (malformed.has(k)) seen.add("SIGNER_CHAIN_HOP_MALFORMED");
    if (rec === undefined) seen.add("SIGNER_CHAIN_HOP_MISSING");
    if (ambiguous.has(k)) seen.add("SIGNER_CHAIN_HOP_AMBIGUOUS");
    if (rec !== undefined && rec.bundleVersion !== entry.bundle.bundleVersion) seen.add("SIGNER_CHAIN_BUNDLE_VERSION_MISMATCH");
    if (revokedSet === undefined) seen.add("SIGNER_CHAIN_REVOCATION_EVIDENCE_MISSING");
    if ((rec !== undefined && rec.status === "REVOKED") || (revokedSet !== undefined && revokedSet.has(k))) seen.add("SIGNER_CHAIN_HOP_REVOKED");
    if (foreignEdgeInto.has(k)) seen.add("SIGNER_CHAIN_BUNDLE_VERSION_MISMATCH");
    if (k !== root) {
      const ps = parents.get(k) ?? [];
      if (ps.length === 0) seen.add("SIGNER_NOT_REACHABLE");
      for (const p of [...ps].sort()) visit(p);
    }
    onPath.delete(k);
  };
  visit(serializeKeyId(signerKeyId));
  const failureCodes = SIGNER_LINEAGE_FAILURE_CODES.filter((c) => seen.has(c));
  return Object.freeze({
    outcome: failureCodes.length === 0 ? "RESOLVED" : "FAILED",
    chain: Object.freeze([...chain]),
    failureCodes: Object.freeze(failureCodes),
  });
}

/**
 * Thin wrapper: true iff `registryRevocationState` is `REVOKED`.
 * `false` does NOT mean "safe to authorize": it is also returned for NO_ENTRY, NO_EVIDENCE and NO_RECORD. Never authorize on
 * `false`; decide on `registryRevocationState(...) === "NOT_REVOKED"`.
 */
export function isKeyRevokedByRegistry(
  registry: TrustAnchorRegistry,
  bundleVersion: number,
  keyId: KeyId,
): boolean {
  return registryRevocationState(registry, bundleVersion, keyId) === "REVOKED";
}
