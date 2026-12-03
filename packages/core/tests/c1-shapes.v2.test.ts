// SPDX-License-Identifier: Apache-2.0
// A2 VERSIONED (Chair ruling A2, Owner approval, 29 Nov): identical to the superseded original (items/launch/w1reg/superseded/) except the
// revokedKeyIds-at-verifyAttestation rows marked A2, which now require a fail-closed RETURN (never a throw, no caller has()). See A2-SUPERSESSION-REGISTRATION.md.
// CONTINUOUS-1 Phase 3 (Chair C12-B): unsupported container shapes fail closed. A non-iterable Map-like whose get changes answers,
// a non-iterable Set-like and a non-iterable registry container are REFUSED (UnsupportedInputShapeError), before any of their
// functions is called: no lazy reference, no memo, no deferred read. A Map holding `undefined` keeps has() === true. Ordinary
// Map / Set inputs are positive controls whose verdict is identical to fa3c0aa's. Written BEFORE the change; run on an unmodified
// fa3c0aa extraction first. Synthetic keys only.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import { ed25519PublicKey, issueAttestation, serializeKeyId, verifyAttestation } from "@blackbox/core";
import type { TrustAnchorBundle, VerificationContext } from "@blackbox/core";
import { snapshotCounterMap, snapshotObservationSet, snapshotRegistryEntry, snapshotTrustAnchorBundle } from "../src/identity-binding.ts";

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
/** Refused with UnsupportedInputShapeError (by name, so this file loads on fa3c0aa), or what happened instead. */
function outcome(f: () => unknown): string {
  try { const r = f() as { composite?: unknown }; return `RETURNED composite=${String(r?.composite)}`; } catch (e) { return `THREW ${(e as Error).name}`; }
}
const REFUSED = "THREW UnsupportedInputShapeError";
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

test("C1-16 a non-iterable Map-like publicKeysByKeyId whose get changes answers: refused before any read, not deferred", () => {
  let calls = 0;
  const flipping = { get: (k: unknown) => { calls += 1; return calls === 1 && k === KID ? pk : other; }, has: () => true };
  assert.equal(outcome(() => verifyAttestation(receipt, ID, bundle({ publicKeysByKeyId: flipping }), ctx)), REFUSED);
  assert.equal(outcome(() => snapshotTrustAnchorBundle(bundle({ publicKeysByKeyId: flipping }))), REFUSED);
  assert.equal(calls, 0, "the caller's get was called");
});

test("C1-17 a non-iterable Map-like counter or timestamp map: refused (verification context and the counter-map snapshot)", () => {
  let calls = 0;
  const lying = { get: () => { calls += 1; return 0n; } };
  assert.equal(outcome(() => verifyAttestation(receipt, ID, bundle(), { ...ctx, lastSeenCounterByKeyId: lying } as unknown as VerificationContext)), REFUSED);
  assert.equal(outcome(() => verifyAttestation(receipt, ID, bundle(), { ...ctx, lastSeenTimestampByKeyId: lying } as unknown as VerificationContext)), REFUSED);
  assert.equal(outcome(() => snapshotCounterMap(lying)), REFUSED);
  assert.equal(calls, 0, "the caller's get was called");
});

test("C1-18 a non-iterable Set-like (revokedKeyIds, pastObservations): refused, its has never called", () => {
  let calls = 0;
  const setLike = { has: () => { calls += 1; return false; } };
  assert.equal(a2FailsClosed(() => verifyAttestation(receipt, ID, bundle({ revokedKeyIds: setLike }), ctx)), A2_OK, "C1-18-A2 Set-like: fail-closed return");
  assert.equal(outcome(() => snapshotObservationSet(setLike)), REFUSED);
  class Opaque { readonly marker = 1; }
  assert.equal(a2FailsClosed(() => verifyAttestation(receipt, ID, bundle({ revokedKeyIds: new Opaque() }), ctx)), A2_OK, "C1-18-A2 a non-iterable class instance: fail-closed return");
  assert.equal(calls, 0, "the caller's has was called");
});

test("C1-19 a non-iterable registry container (get only): refused before its get is called", () => {
  let calls = 0;
  const entries = { get: () => { calls += 1; return { bundle: bundle(), nodes: [], edges: [], rootIssuerId: "c1s-issuer", rootKeyVersion: 0 }; } };
  assert.equal(outcome(() => snapshotRegistryEntry({ registryVersion: 1, entries }, 0)), REFUSED);
  assert.equal(calls, 0);
  const real = snapshotRegistryEntry({ registryVersion: 1, entries: new Map([[0, { bundle: bundle(), nodes: [], edges: [], rootIssuerId: "c1s-issuer", rootKeyVersion: 0 }]]) }, 0) as { entries: Map<number, unknown> };
  assert.equal(real.entries.has(0), true, "an ordinary Map registry container is accepted");
});

// Updated in Phase 1 (A1): the Map-like half of this test predates CONTINUOUS-2 Phase 3 (fe56f16), which made snapshot containers
// accept only genuine Maps / Sets, the registry's sealed collections and validated ordinary data. A duck-typed keys()+get() object
// is now REFUSED before either of its functions runs (c2-strict-shapes.test.ts; C3-R20 in c3-reconciliation-coverage.test.ts
// "replaces C1-20's Map-like half"). The genuine-Map half is unchanged.
test("C1-20 genuine Map.has semantics: a genuine Map holding `undefined` for a key reports has === true after the copy; a keys()+get() Map-like is refused before either function runs", () => {
  const m = snapshotCounterMap(new Map<string, unknown>([["k", undefined]])) as Map<string, unknown>;
  assert.equal(m.has("k"), true);
  assert.equal(m.get("k"), undefined);
  assert.equal(m.has("absent"), false);
  const src = new Map<string, unknown>([["k", undefined]]);
  let calls = 0;
  const likeA = { keys: () => { calls += 1; return src.keys(); }, get: (k: string) => { calls += 1; return src.get(k); } };
  assert.equal(outcome(() => snapshotCounterMap(likeA)), REFUSED, "a keys()+get() Map-like holding undefined is refused");
  assert.equal(calls, 0, "the Map-like's keys() and get() were not called before the refusal");
});

test("C1-21 an ordinary data object as a container: a key map is accepted as empty; as the REVOCATION set it is refused (owner ruling 29: fails closed, REVOCATION_EVIDENCE_INVALID)", () => {
  const withSet = verifyAttestation(receipt, ID, bundle({ revokedKeyIds: new Set<string>() }), ctx);
  const withObj = verifyAttestation(receipt, ID, bundle({ revokedKeyIds: {} }), ctx);
  // Owner ruling 29 (28 Nov 2026, "refuse it"). Before: withObj equalled withSet (read as "nothing revoked").
  assert.equal(withSet.composite, true);
  assert.equal(withObj.composite, false);
  assert.equal(withObj.axes.revocation, false);
  assert.ok(withObj.perAxisErrors.some((e) => e.code === "REVOCATION_EVIDENCE_INVALID"), stable(withObj.perAxisErrors));
  assert.ok(!withObj.perAxisErrors.some((e) => e.code === "KEY_REVOKED"), "invalid revocation data is not a revoked key");
  for (const a of ["cryptographic", "semantic", "authorization", "temporal"] as const) assert.equal(withObj.axes[a], withSet.axes[a], `axis ${a} unchanged`);
  assert.equal(stable(verifyAttestation(receipt, ID, bundle({ publicKeysByKeyId: {} }), ctx).axes), stable(verifyAttestation(receipt, ID, bundle({ publicKeysByKeyId: new Map() }), ctx).axes));
});

/** sha256 of stable(verdict) for the ordinary-input controls below, recorded on the unmodified fa3c0aa extraction. */
const CONTROL_VERDICT_FA3C0AA = "644284594c9e2282aa6f7ee5faa27777941f079c49338ad2e834f6e2004712d4";
test("C1-22 positive control: ordinary Map / Set inputs give a verdict identical to fa3c0aa's", () => {
  const verdicts = [
    verifyAttestation(receipt, ID, bundle(), ctx),
    verifyAttestation(receipt, ID, bundle({ revokedKeyIds: new Set([KID]) }), ctx),
    verifyAttestation(receipt, ID, bundle(), { ...ctx, lastSeenCounterByKeyId: new Map([[KID, 9n]]) }),
  ];
  assert.equal(verdicts[0]?.composite, true);
  assert.equal(verdicts[1]?.composite, false);
  const h = createHash("sha256").update(stable(verdicts)).digest("hex");
  assert.equal(h, CONTROL_VERDICT_FA3C0AA, `control verdict sha256 ${h}`);
});
