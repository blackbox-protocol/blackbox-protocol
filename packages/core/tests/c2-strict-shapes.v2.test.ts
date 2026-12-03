// SPDX-License-Identifier: Apache-2.0
// A2 VERSIONED (Chair ruling A2, Owner approval, 29 Nov): identical to the superseded original (items/launch/w1reg/superseded/) except the
// revokedKeyIds-at-verifyAttestation rows marked A2, which now require a fail-closed RETURN (never a throw, no caller has()). See A2-SUPERSESSION-REGISTRATION.md.
// CONTINUOUS-2 Phase 3 (C1-CHAIR-C, Chair ruling 3): strict shape rejection in the snapshot path. Accepted: a GENUINE Map or Set
// (identified by a native internal-slot probe, not instanceof; any realm), read only with native operations captured at module load
// (an own `entries`, `get`, `keys`, `forEach`, `has`, `size` or `Symbol.iterator` on the object is never called); and an explicitly
// validated ordinary data object (empty container, as before). Refused (UnsupportedInputShapeError) before any of its functions runs:
// duck-typed collection interfaces (keys()+get() objects, arrays, generators, other iterables), Proxies masquerading as collections
// or as ordinary objects, and accessor-bearing objects in a security field. Map.has(key) stays true for a stored `undefined`.
// Written BEFORE the change; run on an unmodified 67a1e3f extraction first. Synthetic keys only.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { runInNewContext } from "node:vm";

import { ed25519PublicKey, issueAttestation, serializeKeyId, verifyAttestation } from "@blackbox/core";
import type { TrustAnchorBundle, VerificationContext } from "@blackbox/core";
import { snapshotCounterMap, snapshotObservationSet, snapshotRegistryEntry, snapshotTrustAnchorBundle } from "../src/identity-binding.ts";
import { buildTrustAnchorRegistry } from "../src/trust-anchor-registry.ts";

const sk = new Uint8Array(32).map((_, i) => (i * 5 + 21) & 0xff);
const pk = ed25519PublicKey(sk);
const ID = { issuerId: "c1s-issuer", keyVersion: 0 };
const KID = serializeKeyId(ID);
const other = ed25519PublicKey(new Uint8Array(32).map((_, i) => (i * 3 + 7) & 0xff));
const receipt = issueAttestation({ issuerId: "c1s-issuer", keyVersion: 0, secretKey: sk, publicKey: pk, nonce: new Uint8Array(16).fill(0x2c),
  counter: 4n, timestamp: "2026-06-01T00:00:00Z", bundleVersion: 0, payload: new Uint8Array([7, 7]), streamId: "c1s-stream" });
const bundle = (over: Partial<Record<keyof TrustAnchorBundle, unknown>> = {}): TrustAnchorBundle => ({
  bundleVersion: 0, authorizedIssuers: [ID], publicKeysByKeyId: new Map([[KID, pk]]), revokedKeyIds: new Set<string>(), ...over,
} as TrustAnchorBundle);
const ctx: VerificationContext = { currentTimestamp: "2026-06-07T00:00:00Z" };
function outcome(f: () => unknown): string {
  try { const r = f() as { composite?: unknown }; return `RETURNED composite=${String(r?.composite)}`; } catch (e) { return `THREW ${(e as Error).name}`; }
}
const REFUSED = "THREW UnsupportedInputShapeError";
const ACCEPTED_OK = "RETURNED composite=true";
/** A2: returned (no throw), composite false, axes.revocation false, REVOCATION_EVIDENCE_INVALID, no KEY_REVOKED. */
function a2FailsClosed(f: () => unknown): string {
  try {
    const r = f() as { composite?: unknown; axes?: { revocation?: unknown }; perAxisErrors?: Array<{ code: string }> };
    const codes = (r.perAxisErrors ?? []).map((e) => e.code);
    return r.composite === false && r.axes?.revocation === false && codes.includes("REVOCATION_EVIDENCE_INVALID") && !codes.includes("KEY_REVOKED") ? "A2_FAIL_CLOSED" : `RETURNED ${JSON.stringify({ composite: r.composite, codes })}`;
  } catch (e) { return `THREW ${(e as Error).name}`; }
}
const A2_OK = "A2_FAIL_CLOSED";

const stable = (v: unknown): string => JSON.stringify(v, (_k, x: unknown) => (typeof x === "bigint" ? `${x.toString()}n` : x instanceof Uint8Array ? Buffer.from(x).toString("hex") : x));
/** A counter of calls into caller-owned functions. */
function spy(): { hit: (name: string) => void; calls: () => string[] } { const c: string[] = []; return { hit: (n) => c.push(n), calls: () => c.slice() }; }
const ENTRY = { bundle: bundle(), nodes: [], edges: [], rootIssuerId: "c1s-issuer", rootKeyVersion: 0 };

test("C2-20 a non-iterable class with keys() and get() but no Symbol.iterator: refused before either function runs (bundle, context, counter map, registry)", () => {
  const s = spy();
  class KeysGet { keys() { s.hit("keys"); return [KID][Symbol.iterator](); } get(k: unknown) { s.hit("get"); return k === KID ? pk : undefined; } }
  assert.equal(outcome(() => verifyAttestation(receipt, ID, bundle({ publicKeysByKeyId: new KeysGet() }), ctx)), REFUSED);
  assert.equal(outcome(() => snapshotTrustAnchorBundle(bundle({ publicKeysByKeyId: new KeysGet() }))), REFUSED);
  assert.equal(outcome(() => verifyAttestation(receipt, ID, bundle(), { ...ctx, lastSeenCounterByKeyId: new KeysGet() } as unknown as VerificationContext)), REFUSED);
  assert.equal(outcome(() => snapshotCounterMap(new KeysGet())), REFUSED);
  assert.equal(outcome(() => snapshotRegistryEntry({ registryVersion: 1, entries: new KeysGet() }, 0)), REFUSED);
  assert.deepEqual(s.calls(), [], "a caller function ran");
});

test("C2-21 a GENUINE Map / Set with overridden own entries, get, keys, has, forEach, size and Symbol.iterator: accepted as a Map / Set, the overrides are never called", () => {
  const s = spy();
  const poison = <T extends object>(o: T): T => {
    for (const k of ["entries", "get", "keys", "values", "has", "forEach", "set", "add"]) Object.defineProperty(o, k, { value: () => { s.hit(k); throw new Error(`override ${k}`); } });
    Object.defineProperty(o, Symbol.iterator, { value: () => { s.hit("iterator"); return [][Symbol.iterator](); } });
    Object.defineProperty(o, "size", { get: () => { s.hit("size"); return 0; } });
    return o;
  };
  // the real contents give the right key; every override would give nothing or throw
  assert.equal(outcome(() => verifyAttestation(receipt, ID, bundle({ publicKeysByKeyId: poison(new Map([[KID, pk]])) }), ctx)), ACCEPTED_OK);
  const copy = snapshotTrustAnchorBundle(bundle({ publicKeysByKeyId: poison(new Map([[KID, pk]])) })).publicKeysByKeyId as Map<string, Uint8Array>;
  assert.equal(copy.size, 1);
  assert.deepEqual([...copy.keys()], [KID]);
  // a genuine Set whose overrides would hide the revocation: the real contents revoke the key
  assert.equal(outcome(() => verifyAttestation(receipt, ID, bundle({ revokedKeyIds: poison(new Set([KID])) }), ctx)), "RETURNED composite=false");
  assert.deepEqual([...(snapshotObservationSet(poison(new Set(["a", "b"]))) as Set<string>)], ["a", "b"]);
  // registry entries: a genuine Map whose get would hand back another entry
  const reg = snapshotRegistryEntry({ registryVersion: 1, entries: poison(new Map([[0, ENTRY]])) }, 0) as { entries: Map<number, { rootIssuerId: string }> };
  assert.equal(reg.entries.get(0)?.rootIssuerId, "c1s-issuer");
  assert.deepEqual(s.calls(), [], "an override on a genuine Map / Set was called");
});

test("C2-22 a Proxy wrapping a real Map, a real Set, or an ordinary object: refused (bundle, context, registry, observation set)", () => {
  const traps: string[] = [];
  const handler: ProxyHandler<object> = { get: (t, k, r) => { traps.push(`get:${String(k)}`); const v = Reflect.get(t, k, r); return typeof v === "function" ? v.bind(t) : v; } };
  assert.equal(outcome(() => verifyAttestation(receipt, ID, bundle({ publicKeysByKeyId: new Proxy(new Map([[KID, pk]]), handler) }), ctx)), REFUSED, "Proxy(Map) as publicKeysByKeyId");
  assert.equal(a2FailsClosed(() => verifyAttestation(receipt, ID, bundle({ revokedKeyIds: new Proxy(new Set<string>(), handler) }), ctx)), A2_OK, "C2-22-A2 Proxy(Set) as revokedKeyIds: fail-closed return");
  assert.equal(a2FailsClosed(() => verifyAttestation(receipt, ID, bundle({ revokedKeyIds: new Proxy({}, handler) }), ctx)), A2_OK, "C2-22-A2 Proxy({}) as revokedKeyIds: fail-closed return");
  assert.equal(outcome(() => verifyAttestation(receipt, ID, bundle(), { ...ctx, lastSeenCounterByKeyId: new Proxy(new Map(), handler) } as unknown as VerificationContext)), REFUSED, "Proxy(Map) counter map");
  assert.equal(outcome(() => snapshotRegistryEntry({ registryVersion: 1, entries: new Proxy(new Map([[0, ENTRY]]), handler) }, 0)), REFUSED, "Proxy(Map) registry entries");
  assert.equal(outcome(() => snapshotObservationSet(new Proxy(new Set(["x"]), handler))), REFUSED, "Proxy(Set) observations");
  assert.deepEqual(traps.filter((t) => /get:(get|keys|has|entries|forEach|size|Symbol\(Symbol\.iterator\))/.test(t)), [], "a collection method was reached through the Proxy");
});

test("C2-23 a genuine Map / Set from ANOTHER realm (node:vm context) is accepted and copied; instanceof would have said no", () => {
  const xMap = runInNewContext("new Map([[kid, key]])", { kid: KID, key: pk }) as Map<string, Uint8Array>;
  const xSet = runInNewContext("new Set([kid])", { kid: KID }) as Set<string>;
  assert.equal(xMap instanceof Map, false, "the probe must not rely on instanceof");
  assert.equal(outcome(() => verifyAttestation(receipt, ID, bundle({ publicKeysByKeyId: xMap }), ctx)), ACCEPTED_OK);
  assert.equal(outcome(() => verifyAttestation(receipt, ID, bundle({ revokedKeyIds: xSet }), ctx)), "RETURNED composite=false", "a cross-realm Set revokes");
  const xUndef = runInNewContext("new Map([['k', undefined]])") as Map<string, unknown>;
  const c = snapshotCounterMap(xUndef) as Map<string, unknown>;
  assert.equal(c.has("k"), true);
});

test("C2-24 an accessor-bearing object in a security field: refused, the getter never runs; so is an ordinary object holding an object value", () => {
  let getterRuns = 0;
  const withGetter = { get [KID]() { getterRuns += 1; return pk; } };
  assert.equal(outcome(() => verifyAttestation(receipt, ID, bundle({ publicKeysByKeyId: withGetter }), ctx)), REFUSED, "publicKeysByKeyId with a getter");
  assert.equal(a2FailsClosed(() => verifyAttestation(receipt, ID, bundle({ revokedKeyIds: { get x() { getterRuns += 1; return true; } } }), ctx)), A2_OK, "C2-24-A2 revokedKeyIds with a getter: fail-closed return");
  assert.equal(outcome(() => snapshotCounterMap({ get k() { getterRuns += 1; return 1n; } })), REFUSED, "counter map with a getter");
  assert.equal(outcome(() => snapshotRegistryEntry({ registryVersion: 1, entries: { get 0() { getterRuns += 1; return ENTRY; } } }, 0)), REFUSED, "registry entries with a getter");
  assert.equal(getterRuns, 0, "a getter ran");
  assert.equal(outcome(() => verifyAttestation(receipt, ID, bundle({ publicKeysByKeyId: { [KID]: pk } }), ctx)), REFUSED, "an ordinary object holding a byte array");
});

test("C2-25 genuine Map.has semantics: a stored `undefined` keeps has() === true after the copy", () => {
  const m = snapshotCounterMap(new Map<string, unknown>([["k", undefined]])) as Map<string, unknown>;
  assert.equal(m.has("k"), true);
  assert.equal(m.get("k"), undefined);
  assert.equal(m.has("absent"), false);
});

test("C2-26 duck-typed collection interfaces are refused: an array of entries, an array as a Set, a generator, a frozen get/has object", () => {
  assert.equal(outcome(() => verifyAttestation(receipt, ID, bundle({ publicKeysByKeyId: [[KID, pk]] }), ctx)), REFUSED, "array of entries as a Map");
  assert.equal(a2FailsClosed(() => verifyAttestation(receipt, ID, bundle({ revokedKeyIds: [KID] }), ctx)), A2_OK, "C2-26-A2 array as a Set: fail-closed return");
  function* gen(): Generator<[string, Uint8Array]> { yield [KID, pk]; }
  assert.equal(outcome(() => verifyAttestation(receipt, ID, bundle({ publicKeysByKeyId: gen() }), ctx)), REFUSED, "generator as a Map");
  assert.equal(outcome(() => snapshotObservationSet(Object.freeze({ has: () => true }))), REFUSED, "frozen has-object as a Set");
  assert.equal(outcome(() => snapshotRegistryEntry({ registryVersion: 1, entries: [[0, ENTRY]] }, 0)), REFUSED, "array of entries as the registry");
});

/** sha256 of stable(verdict) for the ordinary-input controls (the C1-22 inputs), recorded on fa3c0aa and unchanged at 67a1e3f. */
const CONTROL_VERDICT = "644284594c9e2282aa6f7ee5faa27777941f079c49338ad2e834f6e2004712d4";
test("C2-27 positive controls: genuine Map / Set inputs give the verdict bytes recorded before this round; an empty ordinary object as the REVOCATION set is refused (owner ruling 29)", () => {
  const verdicts = [
    verifyAttestation(receipt, ID, bundle(), ctx),
    verifyAttestation(receipt, ID, bundle({ revokedKeyIds: new Set([KID]) }), ctx),
    verifyAttestation(receipt, ID, bundle(), { ...ctx, lastSeenCounterByKeyId: new Map([[KID, 9n]]) }),
  ];
  const h = createHash("sha256").update(stable(verdicts)).digest("hex");
  assert.equal(h, CONTROL_VERDICT, `control verdict sha256 ${h}`);
  // Owner ruling 29 (28 Nov 2026, "refuse it"). Before: both equalled verdicts[0] (read as "nothing revoked").
  for (const bad of [{}, Object.create(null) as object]) {
    const v = verifyAttestation(receipt, ID, bundle({ revokedKeyIds: bad }), ctx);
    assert.equal(v.composite, false);
    assert.equal(v.axes.revocation, false);
    assert.ok(v.perAxisErrors.some((e) => e.code === "REVOCATION_EVIDENCE_INVALID"), stable(v.perAxisErrors));
    assert.ok(!v.perAxisErrors.some((e) => e.code === "KEY_REVOKED"), "invalid revocation data is not a revoked key");
  }
});

test("C2-28 the trust-anchor registry's own sealed collections (GREEN-2 SealedMap / SealedSet) are accepted by their private-field brand and copied; a Proxy over one, or an object that only shares its prototype, is refused", () => {
  const reg = buildTrustAnchorRegistry([{ ...ENTRY, bundle: bundle({ revokedKeyIds: new Set(["c1s-other:0"]) }) }]);
  let snap: { entries: Map<number, { bundle: TrustAnchorBundle }> } | null = null;
  assert.doesNotThrow(() => { snap = snapshotRegistryEntry(reg, 0) as unknown as { entries: Map<number, { bundle: TrustAnchorBundle }> }; }, "the registry's own sealed entries were refused");
  assert.ok(snap !== null);
  const copied = (snap as unknown as { entries: Map<number, { bundle: TrustAnchorBundle }> }).entries.get(0)!.bundle;
  assert.ok(copied.publicKeysByKeyId instanceof Map && copied.publicKeysByKeyId.has(KID), "the sealed key map was copied into a Map");
  assert.ok(copied.revokedKeyIds instanceof Set && copied.revokedKeyIds.has("c1s-other:0"), "the sealed revocation set was copied into a Set");
  const sealedKeys = reg.entries.get(0)!.bundle.publicKeysByKeyId as object;
  assert.equal(outcome(() => verifyAttestation(receipt, ID, bundle({ publicKeysByKeyId: sealedKeys }), ctx)), ACCEPTED_OK, "a SealedMap as publicKeysByKeyId");
  assert.equal(outcome(() => verifyAttestation(receipt, ID, bundle({ publicKeysByKeyId: new Proxy(sealedKeys, {}) }), ctx)), REFUSED, "a Proxy over a SealedMap");
  assert.equal(outcome(() => verifyAttestation(receipt, ID, bundle({ publicKeysByKeyId: Object.create(Object.getPrototypeOf(sealedKeys) as object) as object }), ctx)), REFUSED, "an object sharing the SealedMap prototype");
  assert.equal(outcome(() => snapshotRegistryEntry({ registryVersion: 1, entries: new Proxy(reg.entries as object, {}) }, 0)), REFUSED, "a Proxy over the sealed registry entries");
});