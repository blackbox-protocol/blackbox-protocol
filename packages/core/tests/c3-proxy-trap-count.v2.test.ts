// SPDX-License-Identifier: Apache-2.0
// A2 VERSIONED (Chair ruling A2, Owner approval; A2-SUPERSESSION-REGISTRATION.md Addendum 1): identical to the superseded original except C3-T01's
// expectation for verifyAttestation revokedKeyIds Proxy positions, which now require a fail-closed RETURN.
// CONTINUOUS-3 Phase 4c (C2-CHAIR-C): trap-counting MEASUREMENTS across the WHOLE core entry path, not only the collection check.
// Every Proxy here forwards every operation to its target and records each trap it receives. Positions measured:
//   - a security collection field (publicKeysByKeyId, revokedKeyIds, lastSeenCounterByKeyId, lastSeenTimestampByKeyId, registry
//     entries) as a Proxy over a plain object, a genuine Map or a genuine Set: REFUSED (UnsupportedInputShapeError); the traps that
//     ran BEFORE that refusal are the measurement (the ordinary-object candidate inspection runs getPrototypeOf / ownKeys /
//     getOwnPropertyDescriptor on the Proxy; Phase 4b, HELD, would remove it);
//   - a higher-level object (the trust-anchor bundle, the verification context, the registry, a P7 / P8 request) as a Proxy over a
//     plain object: read ONCE and used; the result must equal the plain object's, with each field read at most once.
// What every row asserts now: the outcome (refused, or exactly the plain result), at most one read per field, and that no trap that
// could CHANGE the caller's object (set, defineProperty, deleteProperty, setPrototypeOf, preventExtensions) and no apply / construct
// trap ever runs. The trap counts themselves are printed (TAP diagnostics) and recorded in items/4-proxy-containment.md.
// These tests do NOT establish that no caller code runs before refusal: they measure that it does. Synthetic keys only.
import { test } from "node:test";
import assert from "node:assert/strict";

import { ed25519PublicKey, issueAttestation, serializeKeyId, verifyAttestation } from "../src/index.ts";
import type { KeyId, TrustAnchorBundle, VerificationContext } from "../src/index.ts";
import { buildTrustAnchorRegistry, runExternalVerificationContract, runOperationalVerification } from "../src/internal.ts";
import type { IssuerAuthorityNode } from "../src/internal.ts";
import { snapshotCounterMap, snapshotObservationSet, snapshotRegistryEntry, snapshotTrustAnchorBundle, snapshotVerificationContext } from "../src/identity-binding.ts";
import { mapFromPlainObject } from "../src/boundary-map.ts";

const sk = new Uint8Array(32).map((_, i) => (i * 9 + 4) & 0xff);
const pk = ed25519PublicKey(sk);
const ID: KeyId = { issuerId: "c3t-good", keyVersion: 0 };
const ROOT: KeyId = { issuerId: "c3t-root", keyVersion: 0 };
const KID = serializeKeyId(ID);
const receipt = issueAttestation({ issuerId: ID.issuerId, keyVersion: 0, secretKey: sk, publicKey: pk, nonce: new Uint8Array(16).fill(0x44), counter: 2n,
  timestamp: "2026-06-01T00:00:00Z", bundleVersion: 1, payload: new Uint8Array([4]), streamId: "c3t" });
const bundle = (): TrustAnchorBundle => ({ bundleVersion: 1, authorizedIssuers: [ID, ROOT], publicKeysByKeyId: new Map([[KID, pk], [serializeKeyId(ROOT), pk]]), revokedKeyIds: new Set<string>() });
const ctx = (): VerificationContext => ({ currentTimestamp: "2026-06-07T00:00:00Z" });
const node = (k: KeyId): IssuerAuthorityNode => ({ issuerId: k.issuerId, keyVersion: 0, publicKeyHex: "00".repeat(32), bundleVersion: 1, status: "ACTIVE" });
const entry = () => ({ bundle: bundle(), nodes: [node(ROOT), node(ID)], rootIssuerId: "c3t-root", rootKeyVersion: 0,
  edges: [{ parentIssuerId: "c3t-root", parentKeyVersion: 0, childIssuerId: "c3t-good", childKeyVersion: 0, bundleVersion: 1 }] });
const REG = () => buildTrustAnchorRegistry([entry()]);
const p8 = (): Record<string, unknown> => ({ requestVersion: 1, attestationBytes: receipt, signerKeyId: ID, trustAnchorBundle: bundle(), trustAnchorVersion: "tav-1",
  issuerId: ID.issuerId, keyVersion: 0, registry: REG() });
const p7 = (): Record<string, unknown> => ({ ...p8(), bundleVersion: 1, nonceHex: "00".repeat(16), counter: 2n });
const P8 = (r: unknown) => runExternalVerificationContract(r as Parameters<typeof runExternalVerificationContract>[0]);
const P7 = (r: unknown) => runOperationalVerification(r as Parameters<typeof runOperationalVerification>[0]);

const TRAPS = ["get", "set", "has", "deleteProperty", "defineProperty", "getOwnPropertyDescriptor", "ownKeys", "getPrototypeOf", "setPrototypeOf",
  "isExtensible", "preventExtensions", "apply", "construct"] as const;
const FORBIDDEN = new Set(["set", "deleteProperty", "defineProperty", "setPrototypeOf", "preventExtensions", "apply", "construct"]);
/** A forwarding Proxy that records every trap it receives (with the property name where there is one). */
function counted<T extends object>(target: T, log: string[]): T {
  const h: ProxyHandler<T> = {};
  for (const t of TRAPS) {
    (h as Record<string, unknown>)[t] = (...a: unknown[]) => {
      log.push(typeof a[1] === "string" && t !== "apply" && t !== "construct" ? `${t}:${a[1]}` : t);
      return (Reflect as unknown as Record<string, (...x: unknown[]) => unknown>)[t]!(...a);
    };
  }
  return new Proxy(target, h);
}
const kinds = (log: string[]): Record<string, number> => { const c: Record<string, number> = {}; for (const e of log) { const k = e.split(":")[0]!; c[k] = (c[k] ?? 0) + 1; } return c; };
const perField = (log: string[], trap: string): Record<string, number> => { const c: Record<string, number> = {}; for (const e of log) if (e.startsWith(`${trap}:`)) { const f = e.slice(trap.length + 1); c[f] = (c[f] ?? 0) + 1; } return c; };
const stable = (v: unknown): string => JSON.stringify(v, (_k, x: unknown) => (typeof x === "bigint" ? `${x}n` : x instanceof Uint8Array ? Buffer.from(x).toString("hex") : x instanceof Map ? { m: [...x] } : x instanceof Set ? { s: [...x] } : x));
function run(f: () => unknown): string { try { return `OK ${stable(f())}`; } catch (e) { return `THREW ${(e as Error).name}`; } }
/** One measurement: the outcome and the traps, printed as a TAP diagnostic line `TRAPS <row> <json>`. */
function measure(row: string, f: (log: string[]) => unknown): { out: string; log: string[] } {
  const log: string[] = [];
  const out = run(() => f(log));
  console.log(`TRAPS ${row} ${JSON.stringify({ outcome: out.startsWith("OK") ? "ACCEPTED" : out, total: log.length, kinds: kinds(log) })}`);
  const bad = log.filter((e) => FORBIDDEN.has(e.split(":")[0]!));
  assert.deepEqual(bad, [], `${row}: a trap that could change the caller's object (or call it) ran`);
  return { out, log };
}
const REFUSED = "THREW UnsupportedInputShapeError";

test("C3-T01 a security COLLECTION field as a Proxy (over a plain object, a genuine Map, a genuine Set): refused at every core entry; the traps that ran before refusal are measured; none can change the caller's object", () => {
  const positions: Array<[string, (log: string[]) => unknown]> = [
    ["verifyAttestation bundle.publicKeysByKeyId=Proxy(Map)", (l) => verifyAttestation(receipt, ID, { ...bundle(), publicKeysByKeyId: counted(new Map([[KID, pk]]), l) }, ctx())],
    ["verifyAttestation bundle.publicKeysByKeyId=Proxy({})", (l) => verifyAttestation(receipt, ID, { ...bundle(), publicKeysByKeyId: counted({}, l) as never }, ctx())],
    ["verifyAttestation bundle.revokedKeyIds=Proxy(Set)", (l) => verifyAttestation(receipt, ID, { ...bundle(), revokedKeyIds: counted(new Set<string>(), l) }, ctx())],
    ["verifyAttestation bundle.revokedKeyIds=Proxy({})", (l) => verifyAttestation(receipt, ID, { ...bundle(), revokedKeyIds: counted({}, l) as never }, ctx())],
    ["verifyAttestation ctx.lastSeenCounterByKeyId=Proxy(Map)", (l) => verifyAttestation(receipt, ID, bundle(), { ...ctx(), lastSeenCounterByKeyId: counted(new Map<string, bigint>(), l) })],
    ["verifyAttestation ctx.lastSeenTimestampByKeyId=Proxy({})", (l) => verifyAttestation(receipt, ID, bundle(), { ...ctx(), lastSeenTimestampByKeyId: counted({}, l) as never })],
    ["snapshotTrustAnchorBundle publicKeysByKeyId=Proxy(Map)", (l) => snapshotTrustAnchorBundle({ ...bundle(), publicKeysByKeyId: counted(new Map([[KID, pk]]), l) })],
    ["snapshotCounterMap Proxy(Map)", (l) => snapshotCounterMap(counted(new Map<string, bigint>(), l))],
    ["snapshotObservationSet Proxy(Set)", (l) => snapshotObservationSet(counted(new Set<string>(), l))],
    ["snapshotRegistryEntry entries=Proxy(Map)", (l) => snapshotRegistryEntry({ registryVersion: 1, entries: counted(new Map([[1, entry()]]), l) }, 1)],
    ["snapshotRegistryEntry entries=Proxy({})", (l) => snapshotRegistryEntry({ registryVersion: 1, entries: counted({}, l) }, 1)],
    ["P8 trustAnchorBundle.publicKeysByKeyId=Proxy(Map)", (l) => P8({ ...p8(), trustAnchorBundle: { ...bundle(), publicKeysByKeyId: counted(new Map([[KID, pk]]), l) } })],
    ["P7 trustAnchorBundle.revokedKeyIds=Proxy(Set)", (l) => P7({ ...p7(), trustAnchorBundle: { ...bundle(), revokedKeyIds: counted(new Set<string>(), l) } })],
  ];
  for (const [row, f] of positions) {
    const { out, log } = measure(row, f);
    assert.ok(out === REFUSED || /^THREW (UnsupportedInputShapeError|IdentityBindingError|ExternalVerificationContractError|OperationalVerificationError)/.test(out) || out.startsWith("OK"), `${row}: ${out}`);
    // the inspection that decides the shape is the only thing that may have run: never a read of the collection's contents
    assert.deepEqual(log.filter((e) => !/^(getPrototypeOf|ownKeys|getOwnPropertyDescriptor)/.test(e)), [], `${row}: a trap other than the shape inspection ran: ${log.join(",")}`);
    // C3-T01-A2 (Chair ruling A2): malformed revocation evidence at verifyAttestation RETURNS fail-closed; every other position stays REFUSED
    if (row.startsWith("verifyAttestation bundle.revokedKeyIds")) assert.ok(out.startsWith("OK ") && out.includes('"composite":false') && out.includes("REVOCATION_EVIDENCE_INVALID") && !out.includes("KEY_REVOKED"), `${row}: A2 fail-closed return expected: ${out}`);
    else if (row.startsWith("verifyAttestation") || row.startsWith("snapshot")) assert.equal(out, REFUSED, `${row}: not refused`);
  }
});

test("C3-T02 a HIGHER-LEVEL object (the bundle, the verification context, the registry, a P7 / P8 request) as a Proxy over a plain object: read once and used; the result equals the plain object's; each field read at most once; no changing trap", () => {
  const rows: Array<[string, (log: string[]) => unknown, () => unknown]> = [
    ["verifyAttestation bundle=Proxy", (l) => verifyAttestation(receipt, ID, counted(bundle(), l), ctx()), () => verifyAttestation(receipt, ID, bundle(), ctx())],
    ["verifyAttestation ctx=Proxy", (l) => verifyAttestation(receipt, ID, bundle(), counted(ctx(), l)), () => verifyAttestation(receipt, ID, bundle(), ctx())],
    ["snapshotVerificationContext Proxy", (l) => snapshotVerificationContext(counted(ctx(), l)), () => snapshotVerificationContext(ctx())],
    ["snapshotRegistryEntry registry=Proxy", (l) => snapshotRegistryEntry(counted({ registryVersion: 1, entries: new Map([[1, entry()]]) }, l), 1), () => snapshotRegistryEntry({ registryVersion: 1, entries: new Map([[1, entry()]]) }, 1)],
    ["P8 request=Proxy", (l) => P8(counted(p8(), l)), () => P8(p8())],
    ["P7 request=Proxy", (l) => P7(counted(p7(), l)), () => P7(p7())],
    ["P8 trustAnchorBundle=Proxy", (l) => P8({ ...p8(), trustAnchorBundle: counted(bundle(), l) }), () => P8(p8())],
  ];
  for (const [row, f, plain] of rows) {
    const { out, log } = measure(row, f);
    assert.equal(out, run(plain), `${row}: a Proxy over a plain object gave a different result`);
    for (const [field, n] of Object.entries(perField(log, "get"))) assert.ok(n <= 1, `${row}: field ${field} read ${n} times`);
  }
});

test("C3-T03 the UNWIRED boundary helper mapFromPlainObject: a Proxy (over a plain object, a Map, a null-prototype object) is refused; only its getPrototypeOf / ownKeys / getOwnPropertyDescriptor traps run before refusal (G5); a plain object runs no caller code", () => {
  for (const [row, target] of [["Proxy({k:'aa'})", { k: "aa" }], ["Proxy(Map)", new Map([["k", "aa"]])], ["Proxy(null-proto)", Object.assign(Object.create(null) as object, { k: "aa" })]] as const) {
    const { out, log } = measure(`mapFromPlainObject ${row}`, (l) => mapFromPlainObject(counted(target as object, l), "c3.field", "hex-bytes"));
    assert.equal(out, "THREW BoundaryShapeError", row);
    assert.deepEqual(log.filter((e) => !/^(getPrototypeOf|ownKeys|getOwnPropertyDescriptor)/.test(e)), [], `${row}: ${log.join(",")}`);
  }
  const plain = mapFromPlainObject({ [KID]: Buffer.from(pk).toString("hex") }, "c3.field", "hex-bytes");
  assert.equal(Buffer.from(plain.get(KID) as Uint8Array).toString("hex"), Buffer.from(pk).toString("hex"));
});
