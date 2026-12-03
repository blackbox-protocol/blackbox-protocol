// SPDX-License-Identifier: Apache-2.0
// CONTINUOUS-3 Phase 1 (C2-CHAIR-A): registry mutation escape. `sealedMapContents` / `sealedSetContents` (and the static
// `SealedMap.contentsOf` / `SealedSet.contentsOf` they forward) returned the registry's LIVE internal Map / Set: the ReadonlyMap /
// ReadonlySet return types are compile-time only. These tests show that no supported consumer path can change a built registry's
// entry map, a bundle's revoked set, or a bundle's stored public-key bytes after construction: CONTAINER mutation and NESTED-VALUE
// (Uint8Array key bytes) mutation are both covered, and so is a prototype patch made after load that would otherwise receive a
// registry-internal object as its receiver. Written BEFORE the repair and run on the unrepaired ac74b02 code first. Synthetic keys only.
import { test } from "node:test";
import assert from "node:assert/strict";

import { ed25519PublicKey, serializeKeyId } from "@blackbox/core";
import type { TrustAnchorBundle } from "@blackbox/core";
import { snapshotRegistryEntry, snapshotTrustAnchorBundle } from "../src/identity-binding.ts";
import {
  buildTrustAnchorRegistry, lookupBundle, registryRevocationState, sealedMapContents, sealedSetContents,
} from "../src/trust-anchor-registry.ts";

const pk = ed25519PublicKey(new Uint8Array(32).map((_, i) => (i * 7 + 3) & 0xff));
const ID = { issuerId: "c3-issuer", keyVersion: 0 };
const KID = serializeKeyId(ID);
const RID = serializeKeyId({ issuerId: "c3-revoked", keyVersion: 1 });
const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const PK_HEX = hex(pk);
function build() {
  const bundle = {
    bundleVersion: 0, authorizedIssuers: [ID], publicKeysByKeyId: new Map([[KID, Uint8Array.from(pk)]]), revokedKeyIds: new Set([RID]),
  } as TrustAnchorBundle;
  const node = { issuerId: "c3-issuer", keyVersion: 0, publicKeyHex: PK_HEX, bundleVersion: 0, status: "ACTIVE" as const };
  return buildTrustAnchorRegistry([{ bundle, nodes: [node], edges: [], rootIssuerId: "c3-issuer", rootKeyVersion: 0 }]);
}
/** What the registry holds, read only through its own public read operations. */
function state(reg: ReturnType<typeof build>) {
  const e = lookupBundle(reg, 0);
  const keys = e?.bundle.publicKeysByKeyId;
  return {
    versions: [...reg.entries.keys()].join(","), entrySize: reg.entries.size,
    keySize: keys?.size, keyHex: keys?.get(KID) === undefined ? "none" : hex(keys.get(KID)!),
    keyViaValues: keys === undefined ? "" : [...keys.values()].map(hex).join(","), keyViaEntries: keys === undefined ? "" : [...keys.entries()].map(([k, v]) => `${k}=${hex(v)}`).join(","),
    revokedSize: e?.bundle.revokedKeyIds?.size, revokedHas: e?.bundle.revokedKeyIds?.has(RID), revocation: registryRevocationState(reg, 0, { issuerId: "c3-revoked", keyVersion: 1 }),
    activeState: registryRevocationState(reg, 0, ID),
  };
}
const EXPECTED = {
  versions: "0", entrySize: 1, keySize: 1, keyHex: PK_HEX, keyViaValues: PK_HEX, keyViaEntries: `${KID}=${PK_HEX}`,
  revokedSize: 1, revokedHas: true, revocation: "REVOKED", activeState: "NOT_REVOKED",
};

test("C3-01 sealedMapContents on a bundle's key map: a NEW genuine Map each call; set / delete / clear on it leave the registry's key map unchanged", () => {
  const reg = build();
  const keys = lookupBundle(reg, 0)!.bundle.publicKeysByKeyId!;
  const a = sealedMapContents(keys) as Map<unknown, unknown>;
  const b = sealedMapContents(keys) as Map<unknown, unknown>;
  assert.ok(a instanceof Map, "a genuine Map");
  assert.notEqual(a, b, "the same object was handed out twice (a live reference)");
  a.set("c3-attacker:0", new Uint8Array(32));
  a.delete(KID);
  b.clear();
  assert.deepEqual(state(reg), EXPECTED);
});

test("C3-02 sealedMapContents on a bundle's key map: the key BYTES are detached (nested-value mutation does not reach the stored bytes)", () => {
  const reg = build();
  const keys = lookupBundle(reg, 0)!.bundle.publicKeysByKeyId!;
  const a = sealedMapContents(keys) as Map<string, Uint8Array>;
  const b = sealedMapContents(keys) as Map<string, Uint8Array>;
  assert.equal(hex(a.get(KID)!), PK_HEX, "the copy holds the stored bytes");
  assert.notEqual(a.get(KID), b.get(KID), "two copies share one Uint8Array (the stored one)");
  a.get(KID)!.fill(0);
  b.get(KID)!.set([1, 2, 3]);
  assert.deepEqual(state(reg), EXPECTED);
});

test("C3-03 sealedSetContents on a bundle's revoked set: a NEW genuine Set each call; add / delete / clear leave the revocation set and registryRevocationState unchanged", () => {
  const reg = build();
  const rev = lookupBundle(reg, 0)!.bundle.revokedKeyIds!;
  const a = sealedSetContents(rev) as Set<unknown>;
  const b = sealedSetContents(rev) as Set<unknown>;
  assert.ok(a instanceof Set, "a genuine Set");
  assert.notEqual(a, b, "the same object was handed out twice (a live reference)");
  a.delete(RID);
  a.add(KID);
  b.clear();
  assert.deepEqual(state(reg), EXPECTED);
});

test("C3-04 sealedMapContents on the registry's ENTRY map: set / delete / clear on the result leave lookupBundle and the entry map unchanged", () => {
  const reg = build();
  const a = sealedMapContents(reg.entries) as Map<unknown, unknown>;
  assert.ok(a instanceof Map && a.size === 1, "a genuine one-entry Map");
  const forged = { ...lookupBundle(reg, 0)!, rootIssuerId: "c3-attacker" };
  a.set(0, forged);
  a.set(9, forged);
  (sealedMapContents(reg.entries) as Map<unknown, unknown>).clear();
  assert.equal(lookupBundle(reg, 0)!.rootIssuerId, "c3-issuer");
  assert.equal(lookupBundle(reg, 9), undefined);
  assert.deepEqual(state(reg), EXPECTED);
});

test("C3-05 the supported consumer paths (snapshotTrustAnchorBundle, snapshotRegistryEntry): mutating every container and key-byte array they return leaves the registry unchanged", () => {
  const reg = build();
  const snapB = snapshotTrustAnchorBundle(lookupBundle(reg, 0)!.bundle);
  (snapB.publicKeysByKeyId as Map<string, Uint8Array>).get(KID)!.fill(0xee);
  (snapB.publicKeysByKeyId as Map<string, Uint8Array>).clear();
  (snapB.revokedKeyIds as Set<string>).clear();
  const snapR = snapshotRegistryEntry(reg, 0);
  const e = (snapR.entries as unknown as Map<number, { bundle: TrustAnchorBundle }>).get(0)!; // type-only cast (the snapshot is a plain Map)
  (e.bundle.publicKeysByKeyId as Map<string, Uint8Array>).get(KID)!.fill(0xdd);
  (e.bundle.publicKeysByKeyId as Map<string, Uint8Array>).delete(KID);
  (e.bundle.revokedKeyIds as Set<string>).delete(RID);
  (snapR.entries as Map<number, unknown>).clear();
  assert.deepEqual(state(reg), EXPECTED);
});

test("C3-06 every SealedMap read path (get, values, entries, forEach, iterator) hands out fresh key bytes: mutating them leaves the stored bytes unchanged", () => {
  const reg = build();
  const keys = lookupBundle(reg, 0)!.bundle.publicKeysByKeyId!;
  keys.get(KID)!.fill(1);
  for (const v of keys.values()) v.fill(2);
  for (const [, v] of keys.entries()) v.fill(3);
  for (const [, v] of keys) v.fill(4);
  keys.forEach((v) => v.fill(5));
  assert.deepEqual(state(reg), EXPECTED);
});

/**
 * Runs `f` with the Map, Set, Array-iterator, %TypedArray% and Uint8Array built-ins patched (AFTER the registry module loaded) so that
 * every receiver, argument and produced iterator value they see is captured; then restores them, writes to every captured Map, Set
 * and Uint8Array, and returns what `f` returned.
 */
function underPatches<T>(f: () => T): { result: T; capturedCount: number } {
  const TA = Object.getPrototypeOf(Uint8Array.prototype) as Record<PropertyKey, unknown>;
  const ArrIt = Object.getPrototypeOf([][Symbol.iterator]()) as Record<PropertyKey, unknown>;
  const MapIt = Object.getPrototypeOf(new Map()[Symbol.iterator]()) as Record<PropertyKey, unknown>;
  const SetIt = Object.getPrototypeOf(new Set()[Symbol.iterator]()) as Record<PropertyKey, unknown>;
  const captured: unknown[] = [];
  const keep = (v: unknown): void => { captured[captured.length] = v; };
  const saved: [object, PropertyKey, PropertyDescriptor | undefined][] = [];
  const patch = (o: object, k: PropertyKey, d: PropertyDescriptor): void => { saved.push([o, k, Object.getOwnPropertyDescriptor(o, k)]); Object.defineProperty(o, k, { configurable: true, ...d }); };
  const grab = (orig: unknown) => ({ writable: true, value: function (this: unknown, ...args: unknown[]) {
    keep(this); for (let i = 0; i < args.length; i++) keep(args[i]); // (no iterator here: the iterators themselves are patched)
    const r = Reflect.apply(orig as (...a: unknown[]) => unknown, this, args);
    if (r && typeof r === "object" && "value" in (r as object)) keep((r as { value: unknown }).value);
    return r;
  } });
  const grabGetter = (o: object, k: PropertyKey) => { const g = Object.getOwnPropertyDescriptor(o, k)!.get!; return { get(this: unknown) { keep(this); return Reflect.apply(g, this, []); } }; };
  let result: T;
  try {
    for (const k of ["forEach", "set", "get", "has", "keys", "values", "entries", Symbol.iterator] as PropertyKey[]) patch(Map.prototype, k, grab((Map.prototype as never)[k]));
    patch(Map.prototype, "size", grabGetter(Map.prototype, "size"));
    for (const k of ["forEach", "add", "has", "keys", "values", "entries", Symbol.iterator] as PropertyKey[]) patch(Set.prototype, k, grab((Set.prototype as never)[k]));
    patch(Set.prototype, "size", grabGetter(Set.prototype, "size"));
    patch(ArrIt, "next", grab(ArrIt["next"]));
    patch(MapIt, "next", grab(MapIt["next"]));
    patch(SetIt, "next", grab(SetIt["next"]));
    patch(Array.prototype, Symbol.iterator, grab(Array.prototype[Symbol.iterator]));
    patch(Array.prototype, "push", grab(Array.prototype.push));
    for (const k of [Symbol.iterator, "set", "slice", "subarray", "map"] as PropertyKey[]) patch(TA, k, grab(TA[k]));
    patch(Uint8Array.prototype, "constructor", { get(this: unknown) { keep(this); return Uint8Array; } });
    patch(Uint8Array, "from", grab(Uint8Array.from));
    result = f();
  } finally {
    for (const [o, k, d] of saved.reverse()) { if (d) Object.defineProperty(o, k, d); else delete (o as Record<PropertyKey, unknown>)[k]; }
  }
  // whatever the patches received: write to all of it; none of it may be the registry's own state
  for (const c of captured) {
    if (c instanceof Uint8Array) c.fill(0);
    else if (c instanceof Map) c.clear();
    else if (c instanceof Set) c.clear();
    else if (Array.isArray(c)) for (const x of c) { if (x instanceof Uint8Array) x.fill(0); }
  }
  return { result: result!, capturedCount: captured.length };
}

test("C3-07 built-ins patched AFTER load (Map / Set methods and size, Map / Set / Array iterators, Array push, %TypedArray% iterator / set / slice / subarray / map, Uint8Array constructor and from) never receive a registry-internal collection or stored key bytes during sealedMapContents, sealedSetContents or any sealed read", () => {
  const reg = build();
  const keys = lookupBundle(reg, 0)!.bundle.publicKeysByKeyId!;
  const rev = lookupBundle(reg, 0)!.bundle.revokedKeyIds!;
  const { result: out } = underPatches(() => {
    const got: unknown[] = [sealedMapContents(keys), sealedSetContents(rev), sealedMapContents(reg.entries), keys.get(KID), keys.has(KID), keys.size,
      [...keys.keys()], [...keys.values()], [...keys.entries()], [...keys], rev.has(RID), rev.size, [...rev], [...rev.entries()], reg.entries.get(0)];
    keys.forEach((v) => { got.push(v); });
    rev.forEach((v) => { got.push(v); });
    return got;
  });
  assert.equal(out.length, 17, "the reads returned");
  // and writing to everything the reads returned does not reach the registry either
  for (const c of out) {
    if (c instanceof Uint8Array) c.fill(9);
    else if (c instanceof Map || c instanceof Set) c.clear();
    else if (Array.isArray(c)) for (const x of c) { if (x instanceof Uint8Array) x.fill(9); else if (Array.isArray(x) && x[1] instanceof Uint8Array) x[1].fill(9); }
  }
  assert.deepEqual(state(reg), EXPECTED);
});

test("C3-08 a registry BUILT while the built-ins are patched (after load): nothing the patches received is the registry's internal state", () => {
  const { result: reg } = underPatches(() => build());
  assert.deepEqual(state(reg), EXPECTED);
});
