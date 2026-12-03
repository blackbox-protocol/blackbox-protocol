// SPDX-License-Identifier: Apache-2.0
// CONTINUOUS-3 Phase 6c: retroactive hostile tests for CONTINUOUS-2's new core surface (items/6-ledger-c2.json): the exports
// sealedMapContents / sealedSetContents (whose live return was the registry leak, repaired in Phase 1) and the newly accepted input
// shapes of the strict snapshot path (identity-binding.ts). Each row attacks a guarantee the code's own comment claims, by name.
import { test } from "node:test";
import assert from "node:assert/strict";
import { runInNewContext } from "node:vm";

import { ed25519PublicKey, serializeKeyId } from "../src/index.ts";
import type { TrustAnchorBundle } from "../src/index.ts";
import { snapshotCounterMap, snapshotObservationSet, snapshotTrustAnchorBundle } from "../src/identity-binding.ts";
import { buildTrustAnchorRegistry, lookupBundle, sealedMapContents, sealedSetContents } from "../src/trust-anchor-registry.ts";

const pk = ed25519PublicKey(new Uint8Array(32).fill(0x21));
const KID = serializeKeyId({ issuerId: "c3r-i", keyVersion: 0 });
const reg = () => buildTrustAnchorRegistry([{ bundle: { bundleVersion: 0, authorizedIssuers: [{ issuerId: "c3r-i", keyVersion: 0 }], publicKeysByKeyId: new Map([[KID, pk]]), revokedKeyIds: new Set([KID]) } as TrustAnchorBundle,
  nodes: [], edges: [], rootIssuerId: "c3r-i", rootKeyVersion: 0 }]);

test("C3-R1 sealedMapContents / sealedSetContents 'or undefined for anything else': a Proxy over a sealed collection, an object sharing its prototype, a spread copy, a genuine Map / Set, another realm's Map, null and primitives all give undefined; no Proxy trap runs", () => {
  const r = reg();
  const keys = lookupBundle(r, 0)!.bundle.publicKeysByKeyId!;
  const rev = lookupBundle(r, 0)!.bundle.revokedKeyIds!;
  let traps = 0;
  const h: ProxyHandler<object> = {};
  for (const t of ["get", "has", "getPrototypeOf", "ownKeys", "getOwnPropertyDescriptor"] as const) (h as Record<string, unknown>)[t] = (...a: unknown[]) => { traps++; return (Reflect as never as Record<string, (...x: unknown[]) => unknown>)[t]!(...a); };
  const others: unknown[] = [new Proxy(keys, h), Object.create(Object.getPrototypeOf(keys) as object), { ...keys }, new Map([[KID, pk]]), runInNewContext("new Map([['k', 1]])"), null, undefined, 1, "s", r.entries.get(0)];
  // (labels by index: String() on a Proxy would itself run its traps)
  others.forEach((o, i) => assert.equal(sealedMapContents(o), undefined, `map candidate #${i}`));
  [new Proxy(rev, h), Object.create(Object.getPrototypeOf(rev) as object), new Set([KID]), null, KID].forEach((o, i) => assert.equal(sealedSetContents(o), undefined, `set candidate #${i}`));
  assert.equal(traps, 0, "a Proxy trap ran");
  assert.equal(sealedMapContents(rev), undefined, "a SealedSet is not a SealedMap");
  assert.equal(sealedSetContents(keys), undefined, "a SealedMap is not a SealedSet");
});

test("C3-R2 identity-binding 'Read ONLY with the native Map.prototype.forEach captured at load': Map / Set prototype methods patched AFTER load are never called while a genuine Map / Set or a sealed collection is copied, and the copy is correct", () => {
  const calls: string[] = [];
  const saved: [object, PropertyKey, PropertyDescriptor][] = [];
  const patch = (o: object, k: PropertyKey) => { const d = Object.getOwnPropertyDescriptor(o, k)!; saved.push([o, k, d]); Object.defineProperty(o, k, { ...d, value: function (this: unknown, ...a: unknown[]) { calls.push(String(k)); return Reflect.apply(d.value as (...x: unknown[]) => unknown, this, a); } }); };
  const r = reg();
  let snap: TrustAnchorBundle | undefined; let sealedSnap: TrustAnchorBundle | undefined; let counter: unknown; let obs: unknown;
  try {
    for (const k of ["forEach", "get", "has", "entries", "keys", "values", Symbol.iterator] as PropertyKey[]) patch(Map.prototype, k);
    for (const k of ["forEach", "has", "entries", "keys", "values", Symbol.iterator] as PropertyKey[]) patch(Set.prototype, k);
    snap = snapshotTrustAnchorBundle({ bundleVersion: 0, authorizedIssuers: [], publicKeysByKeyId: new Map([[KID, pk]]), revokedKeyIds: new Set([KID]) } as TrustAnchorBundle);
    sealedSnap = snapshotTrustAnchorBundle(lookupBundle(r, 0)!.bundle);
    counter = snapshotCounterMap(new Map([[KID, 3n]]));
    obs = snapshotObservationSet(new Set(["o"]));
  } finally {
    for (const [o, k, d] of saved.reverse()) Object.defineProperty(o, k, d);
  }
  assert.deepEqual(calls, [], "a patched Map / Set method ran during the copy");
  for (const s of [snap!, sealedSnap!]) {
    assert.equal(Buffer.from((s.publicKeysByKeyId as Map<string, Uint8Array>).get(KID)!).toString("hex"), Buffer.from(pk).toString("hex"));
    assert.equal((s.revokedKeyIds as Set<string>).has(KID), true);
  }
  assert.equal((counter as Map<string, bigint>).get(KID), 3n);
  assert.equal((obs as Set<string>).has("o"), true);
});
