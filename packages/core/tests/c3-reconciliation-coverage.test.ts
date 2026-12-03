// SPDX-License-Identifier: Apache-2.0
// CONTINUOUS-3 Phase 3d: replacement adversarial coverage for two of the three HELD test reconciliations (the patches themselves are
// NOT applied: items/3-test-reconciliation/c1-20.patch and green11-p8.patch, AWAITING-OWNER). These rows attack the hostile path each
// held test exercised, in the form it has after CONTINUOUS-2's approved repairs, so the path stays covered whatever the Owner decides:
//   C3-R20 (for C1-20): a duck-typed keys()+get() Map-like holding `undefined` is refused before either function runs, at every field
//          that takes a Map (not only the counter-map snapshot C1-20 used); a genuine Map holding `undefined` keeps has() === true.
//   C3-R8a..c (for GREEN-11 P8): a caller-supplied GENUINE Map / Set subclass whose every method override mutates the request and
//          zeroes the caller's attestation bytes: on P8 and P7, for publicKeysByKeyId and revokedKeyIds, no override runs and the
//          result is exactly the clean request's.
// Synthetic keys only (derived here; no key file is read).
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import { ed25519PublicKey, issueAttestation, serializeKeyId, verifyAttestation } from "../src/index.ts";
import type { KeyId, TrustAnchorBundle, VerificationContext } from "../src/index.ts";
import { buildTrustAnchorRegistry, runExternalVerificationContract, runOperationalVerification } from "../src/internal.ts";
import type { IssuerAuthorityNode } from "../src/internal.ts";
import { snapshotCounterMap, snapshotRegistryEntry, snapshotTrustAnchorBundle } from "../src/identity-binding.ts";

const secret = (n: number): Uint8Array => new Uint8Array(32).map((_, i) => (i * 5 + n) & 0xff);
interface Key { readonly id: KeyId; readonly sk: Uint8Array; readonly pk: Uint8Array }
const key = (n: number, issuerId: string, keyVersion = 0): Key => { const sk = secret(n); return { id: { issuerId, keyVersion }, sk, pk: ed25519PublicKey(sk) }; };
const GOOD = key(2, "r-good");
const ROOT = key(3, "r-root");
const OTHER = key(5, "r-other");
const str = (k: Key): string => serializeKeyId(k.id);
const bundleOf = (keys: Key[], revoked: Set<string>): TrustAnchorBundle => ({
  bundleVersion: 1, authorizedIssuers: keys.map((k) => k.id), publicKeysByKeyId: new Map(keys.map((k) => [str(k), k.pk])), revokedKeyIds: revoked,
});
const WIDE = (): TrustAnchorBundle => bundleOf([GOOD, ROOT, OTHER], new Set([str(OTHER)]));
const node = (k: Key): IssuerAuthorityNode => ({ issuerId: k.id.issuerId, keyVersion: k.id.keyVersion, publicKeyHex: "00".repeat(32), bundleVersion: 1, status: "ACTIVE" });
const REG = () => buildTrustAnchorRegistry([{ bundle: WIDE(), nodes: [node(ROOT), node(GOOD)], rootIssuerId: "r-root", rootKeyVersion: 0,
  edges: [{ parentIssuerId: "r-root", parentKeyVersion: 0, childIssuerId: "r-good", childKeyVersion: 0, bundleVersion: 1 }] }]);
const receipt = (k: Key): Uint8Array => issueAttestation({ issuerId: k.id.issuerId, keyVersion: k.id.keyVersion, secretKey: k.sk, publicKey: k.pk,
  nonce: new Uint8Array(16).fill(0x33), counter: 1n, timestamp: "2026-06-01T00:00:00Z", bundleVersion: 1, payload: new Uint8Array([3]), streamId: "c3r" });
const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const J = (x: unknown): string => JSON.stringify(x, (_k, v: unknown) =>
  typeof v === "bigint" ? `${v}n` : v instanceof Uint8Array ? `u8:${hex(v)}` : v instanceof Map ? { map: [...v] } : v instanceof Set ? { set: [...v] } : v);
const sha = (s: string): string => createHash("sha256").update(s).digest("hex");
type AnyReq = Record<string, unknown>;
const P8 = (r: AnyReq) => runExternalVerificationContract(r as unknown as Parameters<typeof runExternalVerificationContract>[0]);
const P7 = (r: AnyReq) => runOperationalVerification(r as unknown as Parameters<typeof runOperationalVerification>[0]);
function outcome(run: () => unknown): string {
  try {
    const r = run() as { session?: { state?: string; issuerId?: string; keyVersion?: number }; executionState?: string };
    return `OK state=${String(r.session?.state ?? r.executionState)} id=${String(r.session?.issuerId)}:${String(r.session?.keyVersion)} digest=${sha(J(r))}`;
  } catch (e) {
    const x = e as { name?: string; code?: string; field?: string; message?: string };
    return `REJECTED ${String(x.name)} ${String(x.code)} ${String(x.field)}${x.code === undefined ? ` ${String(x.message)}` : ""}`;
  }
}
const p8Base = (): AnyReq => ({ requestVersion: 1, attestationBytes: receipt(GOOD), signerKeyId: GOOD.id, trustAnchorBundle: WIDE(), trustAnchorVersion: "tav-1",
  issuerId: "r-good", keyVersion: 0, registry: REG() });
const p7Base = (): AnyReq => ({ ...p8Base(), bundleVersion: 1, nonceHex: "00".repeat(16), counter: 1n });
/** What a hostile override does: switch the request to another identity and zero the caller's attestation bytes. */
function mutateDuring(req: AnyReq, bytes: Uint8Array, hits: string[], where: string): () => void {
  return () => {
    hits.push(where);
    req["issuerId"] = "r-other"; req["signerKeyId"] = OTHER.id; req["trustAnchorVersion"] = "tav-X";
    req["trustAnchorBundle"] = bundleOf([GOOD, ROOT, OTHER], new Set([str(GOOD)]));
    bytes.fill(0);
  };
}
/** A genuine Map subclass: every read method and the size getter call `hit` first. */
function mutatingMap<K, V>(from: Map<K, V>, hit: (m: string) => void): Map<K, V> {
  class M extends Map<K, V> {
    override get(k: K) { hit("get"); return super.get(k); }
    override has(k: K) { hit("has"); return super.has(k); }
    override forEach(cb: (v: V, k: K, m: Map<K, V>) => void, t?: unknown) { hit("forEach"); super.forEach(cb, t); }
    override entries() { hit("entries"); return super.entries(); }
    override keys() { hit("keys"); return super.keys(); }
    override values() { hit("values"); return super.values(); }
    override [Symbol.iterator]() { hit("iterator"); return super[Symbol.iterator](); }
    override get size() { hit("size"); return super.size; }
  }
  return new M(from);
}
function mutatingSet<T>(from: Set<T>, hit: (m: string) => void): Set<T> {
  class S extends Set<T> {
    override has(v: T) { hit("has"); return super.has(v); }
    override forEach(cb: (v: T, v2: T, s: Set<T>) => void, t?: unknown) { hit("forEach"); super.forEach(cb, t); }
    override entries() { hit("entries"); return super.entries(); }
    override keys() { hit("keys"); return super.keys(); }
    override values() { hit("values"); return super.values(); }
    override [Symbol.iterator]() { hit("iterator"); return super[Symbol.iterator](); }
    override get size() { hit("size"); return super.size; }
  }
  return new S(from);
}

test("C3-R20 (replaces C1-20's Map-like half) a keys()+get() Map-like holding `undefined` is refused before either function runs at every Map-taking field; a genuine Map holding `undefined` keeps has() === true", () => {
  const src = new Map<string, unknown>([[str(GOOD), undefined]]);
  let calls = 0;
  const likeA = () => ({ keys: () => { calls += 1; return src.keys(); }, get: (k: string) => { calls += 1; return src.get(k); } });
  const refused = (f: () => unknown): string => { try { f(); return "ACCEPTED"; } catch (e) { return (e as Error).name; } };
  const ctx: VerificationContext = { currentTimestamp: "2026-06-07T00:00:00Z" };
  const b = { ...WIDE(), authorizedIssuers: [GOOD.id] };
  assert.equal(refused(() => snapshotCounterMap(likeA())), "UnsupportedInputShapeError", "counter-map snapshot");
  assert.equal(refused(() => verifyAttestation(receipt(GOOD), GOOD.id, b, { ...ctx, lastSeenCounterByKeyId: likeA() } as unknown as VerificationContext)), "UnsupportedInputShapeError", "lastSeenCounterByKeyId");
  assert.equal(refused(() => verifyAttestation(receipt(GOOD), GOOD.id, b, { ...ctx, lastSeenTimestampByKeyId: likeA() } as unknown as VerificationContext)), "UnsupportedInputShapeError", "lastSeenTimestampByKeyId");
  assert.equal(refused(() => snapshotTrustAnchorBundle({ ...b, publicKeysByKeyId: likeA() } as unknown as TrustAnchorBundle)), "UnsupportedInputShapeError", "publicKeysByKeyId");
  assert.equal(refused(() => snapshotRegistryEntry({ registryVersion: 1, entries: likeA() }, 1)), "UnsupportedInputShapeError", "registry entries");
  assert.equal(calls, 0, "a caller function ran");
  const genuine = snapshotCounterMap(new Map<string, unknown>([["k", undefined]])) as Map<string, unknown>;
  assert.equal(genuine.has("k"), true);
  assert.equal(genuine.has("absent"), false);
});

for (const [name, base, run] of [["P8", p8Base, P8], ["P7", p7Base, P7]] as const) {
  test(`C3-R8a (replaces GREEN-11 P8) ${name}: a genuine Map subclass as publicKeysByKeyId whose every override mutates the request: no override runs, the clean result`, () => {
    const req = base(); const bytes = req["attestationBytes"] as Uint8Array; const hits: string[] = [];
    const mutate = mutateDuring(req, bytes, hits, "publicKeysByKeyId");
    const w = WIDE();
    req["trustAnchorBundle"] = { ...w, publicKeysByKeyId: mutatingMap(w.publicKeysByKeyId as Map<string, Uint8Array>, (m) => { hits.push(m); mutate(); }) };
    const got = outcome(() => run(req));
    assert.deepEqual(hits, [], `${name}: an override ran`);
    assert.equal(bytes.every((x) => x === 0), false, `${name}: the caller's bytes were zeroed`);
    assert.equal(got, outcome(() => run(base())), `${name}: not the clean result`);
    assert.match(got, /state=FINALIZED/);
  });
  test(`C3-R8b (replaces GREEN-11 P8) ${name}: a genuine Set subclass as revokedKeyIds whose every override mutates the request: no override runs, the clean result`, () => {
    const req = base(); const bytes = req["attestationBytes"] as Uint8Array; const hits: string[] = [];
    const mutate = mutateDuring(req, bytes, hits, "revokedKeyIds");
    const w = WIDE();
    req["trustAnchorBundle"] = { ...w, revokedKeyIds: mutatingSet(w.revokedKeyIds as Set<string>, (m) => { hits.push(m); mutate(); }) };
    const got = outcome(() => run(req));
    assert.deepEqual(hits, [], `${name}: an override ran`);
    assert.equal(bytes.every((x) => x === 0), false, `${name}: the caller's bytes were zeroed`);
    assert.equal(got, outcome(() => run(base())), `${name}: not the clean result`);
  });
}

test("C3-R8c (replaces GREEN-11 P8) the replay-tracker callback, which DOES run during verification, still cannot change the P8 result by mutating the request (the route the held test's patch points to)", () => {
  const req = p8Base(); const bytes = req["attestationBytes"] as Uint8Array; const hits: string[] = [];
  const mutate = mutateDuring(req, bytes, hits, "recordReplayAttempt");
  req["verificationContext"] = { replayMode: "strict", replayTracker: { recordReplayAttempt: () => { mutate(); return { accepted: true as const }; } } };
  const got = outcome(() => P8(req));
  const ref = outcome(() => P8({ ...p8Base(), verificationContext: { replayMode: "strict", replayTracker: { recordReplayAttempt: () => ({ accepted: true as const }) } } }));
  assert.deepEqual(hits, ["recordReplayAttempt"], "the callback did not run: the path was not exercised");
  assert.equal(bytes.every((x) => x === 0), true, "the callback's zeroing did not happen");
  assert.equal(got, ref, "the callback's mutation reached the transcript, session or decision");
  assert.match(got, /state=FINALIZED id=r-good:0/);
});
