// SPDX-License-Identifier: Apache-2.0
// GREEN-2 Part A: blind-review DEFECT on #4 (trust-anchor registry). The sealed key map, revocation set and entries map could be
// read and changed through the built-in Map.prototype / Set.prototype methods (Map.prototype.get.call(keyMap, k) returned the
// registry's own key bytes; set/delete/clear/add went through). After this fix none of that reaches the registry.
import { test } from "node:test";
import assert from "node:assert/strict";
import { ed25519PublicKey, serializeKeyId, verifyAttestation, type TrustAnchorBundle } from "../src/index.ts";
import { buildTrustAnchorRegistry, lookupBundle } from "../src/experimental.ts";
// S8-28 step 5: the internal legacy entry (stream ID optional); listed in packages/core/LEGACY-ISSUANCE-CALLERS.md
import { issueAttestation } from "../src/index.ts";

const KEY = { issuerId: "R", keyVersion: 0 };
const sk = new Uint8Array(32).fill(0x11);
const otherSk = new Uint8Array(32).fill(0x22);
const pk = ed25519PublicKey(sk);
const otherPk = ed25519PublicKey(otherSk);
const hdr = { issuerId: "R", keyVersion: 0, nonce: new Uint8Array(16).fill(1), counter: 1n, timestamp: "2026-11-19T00:00:00Z", bundleVersion: 1, payload: new Uint8Array([0xa0]), streamId: "g2-b4" };

function build() {
  const bundle: TrustAnchorBundle = { bundleVersion: 1, authorizedIssuers: [KEY], publicKeysByKeyId: new Map([[serializeKeyId(KEY), pk]]), revokedKeyIds: new Set(["X:0"]) };
  return buildTrustAnchorRegistry([{ bundle, nodes: [], edges: [], rootIssuerId: "R", rootKeyVersion: 0 }]);
}
const attempt = (f: () => unknown): void => { try { f(); } catch { /* refused: fine */ } };

test("G2-B4-1 the built-in Map / Set prototype methods cannot read out or change the registry's key bytes, key map, revocation set or entries", () => {
  const reg = build();
  const b = lookupBundle(reg, 1)!.bundle;
  const km = b.publicKeysByKeyId as unknown as Map<string, Uint8Array>;
  const rs = b.revokedKeyIds as unknown as Set<string>;
  const en = reg.entries as unknown as Map<number, unknown>;
  attempt(() => (Map.prototype.get.call(km, "R:0") as Uint8Array).fill(0xee));
  attempt(() => { for (const v of Map.prototype.values.call(km)) (v as Uint8Array).fill(0xee); });
  attempt(() => { for (const [, v] of Map.prototype.entries.call(km)) (v as Uint8Array).fill(0xee); });
  attempt(() => Map.prototype.forEach.call(km, (v: Uint8Array) => v.fill(0xee)));
  attempt(() => Map.prototype.set.call(km, "R:0", otherPk));
  attempt(() => Map.prototype.set.call(km, "Y:0", otherPk));
  attempt(() => Map.prototype.delete.call(km, "R:0"));
  attempt(() => Set.prototype.add.call(rs, "R:0"));
  attempt(() => Set.prototype.delete.call(rs, "X:0"));
  attempt(() => Map.prototype.set.call(en, 2, {}));
  attempt(() => Map.prototype.delete.call(en, 1));
  const b2 = lookupBundle(reg, 1)!.bundle;
  assert.deepEqual(b2.publicKeysByKeyId!.get("R:0"), pk);
  assert.equal(b2.publicKeysByKeyId!.size, 1);
  assert.equal(b2.publicKeysByKeyId!.has("Y:0"), false);
  assert.deepEqual([...b2.revokedKeyIds!], ["X:0"]);
  assert.deepEqual([...reg.entries.keys()], [1]);
  attempt(() => Map.prototype.clear.call(km));
  attempt(() => Set.prototype.clear.call(rs));
  attempt(() => Map.prototype.clear.call(en));
  assert.equal(lookupBundle(reg, 1)?.bundle.publicKeysByKeyId?.size, 1);
  assert.equal(lookupBundle(reg, 1)?.bundle.revokedKeyIds?.size, 1);
});

test("G2-B4-2 after those attempts a receipt signed by another key still fails against the registry's bundle, and the real one passes", () => {
  const reg = build();
  const b = lookupBundle(reg, 1)!.bundle;
  const km = b.publicKeysByKeyId as unknown as Map<string, Uint8Array>;
  attempt(() => (Map.prototype.get.call(km, "R:0") as Uint8Array).set(otherPk));
  attempt(() => Map.prototype.set.call(km, "R:0", otherPk));
  const forged = issueAttestation({ ...hdr, secretKey: otherSk, publicKey: otherPk });
  const real = issueAttestation({ ...hdr, secretKey: sk, publicKey: pk });
  assert.equal(verifyAttestation(forged, KEY, lookupBundle(reg, 1)!.bundle).composite, false);
  assert.equal(verifyAttestation(real, KEY, lookupBundle(reg, 1)!.bundle).composite, true);
});

test("G2-B4-3 ordinary reads still work: get returns a copy, iteration, has, size, keys, forEach; the instance methods that change things still throw", () => {
  const reg = build();
  const km = lookupBundle(reg, 1)!.bundle.publicKeysByKeyId!;
  const got = km.get("R:0")!;
  got.fill(0);
  assert.deepEqual(km.get("R:0"), pk);
  assert.deepEqual([...km.keys()], ["R:0"]);
  assert.deepEqual([...km].map(([k, v]) => [k, v.length]), [["R:0", 32]]);
  let n = 0; km.forEach((v) => { n += v.length; }); assert.equal(n, 32);
  assert.throws(() => (km as unknown as Map<string, Uint8Array>).set("R:0", otherPk), TypeError);
  assert.throws(() => (lookupBundle(reg, 1)!.bundle.revokedKeyIds as unknown as Set<string>).add("R:0"), TypeError);
  assert.throws(() => (reg.entries as unknown as Map<number, unknown>).delete(1), TypeError);
  assert.equal(new Map(km).size, 1);
});
