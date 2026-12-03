// SPDX-License-Identifier: Apache-2.0
// GREEN-11 Item 1 (Chair finding G10-C): the identity that was checked must be the ONLY identity used. Every identity- or
// version-bearing field of the request is read EXACTLY ONCE, so a request object whose fields change between reads (a getter,
// a Proxy, a callback that mutates it during verification) cannot pass the binding with one identity and be recorded or
// decided with another. Real entrypoints P8 runExternalVerificationContract and P7 runOperationalVerification.
// The rule every case asserts: the result is EITHER a rejection OR exactly the result of a plain frozen request holding the
// values the entrypoint observed (so the transcript, session and decision name the key whose signature was checked) — never a
// mix. Each getter must also run exactly once. Written BEFORE the change and run on an unmodified dee3129 extraction first.
// Synthetic keys only (derived in the test; no key file is read).
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import { ed25519PublicKey, issueAttestation, serializeKeyId } from "../src/index.ts";
import type { KeyId, TrustAnchorBundle } from "../src/index.ts";
import { buildTrustAnchorRegistry, runExternalVerificationContract, runOperationalVerification } from "../src/internal.ts";
import type { IssuerAuthorityNode, TrustAnchorRegistry } from "../src/internal.ts";

const secret = (n: number): Uint8Array => new Uint8Array(32).map((_, i) => (i * 5 + n) & 0xff);
const nonce = (n: number): Uint8Array => new Uint8Array(16).map((_, i) => (i + n) & 0xff);
interface Key { readonly id: KeyId; readonly sk: Uint8Array; readonly pk: Uint8Array }
const key = (n: number, issuerId: string, keyVersion = 0): Key => { const sk = secret(n); return { id: { issuerId, keyVersion }, sk, pk: ed25519PublicKey(sk) }; };
const GOOD = key(2, "k-good");
const ROOT = key(3, "k-root");
const OTHER = key(5, "k-other");
const REVK = key(6, "k-revoked");
const GOOD_V1 = key(8, "k-good", 1);
const str = (k: Key): string => serializeKeyId(k.id);
const bundleOf = (keys: Key[], revoked: Set<string>, bundleVersion = 1): TrustAnchorBundle => ({
  bundleVersion, authorizedIssuers: keys.map((k) => k.id), publicKeysByKeyId: new Map(keys.map((k) => [str(k), k.pk])), revokedKeyIds: revoked,
});
const WIDE = (): TrustAnchorBundle => bundleOf([GOOD, ROOT, OTHER, REVK, GOOD_V1], new Set([str(REVK)]));
const CLEAN = (): TrustAnchorBundle => bundleOf([GOOD, ROOT], new Set());
const node = (k: Key, status: "ACTIVE" | "REVOKED" = "ACTIVE", bundleVersion = 1): IssuerAuthorityNode =>
  ({ issuerId: k.id.issuerId, keyVersion: k.id.keyVersion, publicKeyHex: "00".repeat(32), bundleVersion, status });
const entry = (b: TrustAnchorBundle, nodes: IssuerAuthorityNode[]) => ({
  bundle: b, nodes, rootIssuerId: "k-root", rootKeyVersion: 0,
  edges: nodes.filter((n) => n.issuerId !== "k-root").map((n) => ({ parentIssuerId: "k-root", parentKeyVersion: 0, childIssuerId: n.issuerId, childKeyVersion: n.keyVersion, bundleVersion: n.bundleVersion })),
});
const REG = (): TrustAnchorRegistry => buildTrustAnchorRegistry([entry(WIDE(), [node(ROOT), node(GOOD), node(OTHER), node(GOOD_V1)])]);
/** A registry with entry 1 (GOOD active) and entry 2 (GOOD revoked): a second bundle version that decides differently. */
const REG12 = (): TrustAnchorRegistry => buildTrustAnchorRegistry([
  entry(WIDE(), [node(ROOT), node(GOOD), node(OTHER)]),
  entry(bundleOf([GOOD, ROOT, OTHER], new Set([str(GOOD)]), 2), [node(ROOT, "ACTIVE", 2), node(GOOD, "REVOKED", 2), node(OTHER, "ACTIVE", 2)]),
]);
const receipt = (k: Key): Uint8Array => issueAttestation({
  issuerId: k.id.issuerId, keyVersion: k.id.keyVersion, secretKey: k.sk, publicKey: k.pk, nonce: nonce(90), counter: 1n,
  timestamp: "2026-06-01T00:00:00Z", bundleVersion: 1, payload: new Uint8Array([9]), streamId: "g9",
});
const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const J = (x: unknown): string => JSON.stringify(x, (_k, v: unknown) =>
  typeof v === "bigint" ? `${v}n` : v instanceof Uint8Array ? `u8:${hex(v)}` : v instanceof Map ? { map: [...v] } : v instanceof Set ? { set: [...v] } : v);
const sha = (s: string): string => createHash("sha256").update(s).digest("hex");

type AnyReq = Record<string, unknown>;
const P8 = (r: AnyReq) => runExternalVerificationContract(r as unknown as Parameters<typeof runExternalVerificationContract>[0]);
const P7 = (r: AnyReq) => runOperationalVerification(r as unknown as Parameters<typeof runOperationalVerification>[0]);
/** The comparable outcome of one run: a rejection (error name, code, field) or the digest of the whole response. */
function outcome(run: () => unknown): string {
  try {
    const r = run() as { session?: { state?: string; issuerId?: string; keyVersion?: number } };
    return `OK state=${String(r.session?.state)} id=${String(r.session?.issuerId)}:${String(r.session?.keyVersion)} digest=${sha(J(r))}`;
  } catch (e) {
    const x = e as { name?: string; code?: string; field?: string; message?: string };
    return `REJECTED ${String(x.name)} ${String(x.code)} ${String(x.field)}${x.code === undefined ? ` ${String(x.message)}` : ""}`;
  }
}
/** A getter that answers `firstValue` on its first read and `laterValue` afterwards, counting its reads. */
function flipping<T>(firstValue: T, laterValue: T) {
  const box = { reads: 0 };
  return { box, get: () => { box.reads += 1; return box.reads === 1 ? firstValue : laterValue; } };
}
const p8Base = (signer: Key = GOOD): AnyReq => ({
  requestVersion: 1, attestationBytes: receipt(signer), signerKeyId: GOOD.id, trustAnchorBundle: WIDE(), trustAnchorVersion: "tav-1",
  issuerId: "k-good", keyVersion: 0, registry: REG(),
});
const p7Base = (signer: Key = GOOD): AnyReq => ({
  requestVersion: 1, attestationBytes: receipt(signer), signerKeyId: GOOD.id, trustAnchorBundle: WIDE(), trustAnchorVersion: "tav-1",
  issuerId: "k-good", keyVersion: 0, registry: REG(), bundleVersion: 1, nonceHex: "00".repeat(16), counter: 1n,
});
const withGetter = (o: AnyReq, field: string, get: () => unknown): AnyReq => {
  const c = { ...o }; delete c[field]; Object.defineProperty(c, field, { get, enumerable: true, configurable: true }); return c;
};

// ------------------------------------------------------------------ getters on the request's identity fields
test("P8 getter on issuerId (k-good on the binding read, k-other afterwards): result is exactly the plain k-good request's; getter read once", () => {
  const g = flipping<unknown>("k-good", "k-other");
  const got = outcome(() => P8(withGetter(p8Base(), "issuerId", g.get)));
  assert.equal(got, outcome(() => P8(p8Base())), "a mix: bound with k-good, recorded or decided with k-other");
  assert.equal(g.box.reads, 1, "issuerId read count");
});

test("P8 getter on keyVersion (0, then 1): result is exactly the plain keyVersion 0 request's; getter read once", () => {
  const g = flipping<unknown>(0, 1);
  const got = outcome(() => P8(withGetter(p8Base(), "keyVersion", g.get)));
  assert.equal(got, outcome(() => P8(p8Base())));
  assert.equal(g.box.reads, 1, "keyVersion read count");
});

test("P8 signerKeyId swapped by a getter (receipt signed by k-other; k-good on the binding read, k-other afterwards): never FINALIZED as k-good", () => {
  // Before: bound as k-good, but the signature check could use k-other's key, so a k-other signature would be recorded as k-good.
  const g = flipping<unknown>(GOOD.id, OTHER.id);
  const got = outcome(() => P8(withGetter(p8Base(OTHER), "signerKeyId", g.get)));
  const ref = outcome(() => P8(p8Base(OTHER))); // the plain request as bound: k-good checked against a k-other signature
  assert.equal(got, ref, "the checked key differs from the recorded key");
  assert.doesNotMatch(got, /state=FINALIZED/, "a k-other signature was finalized under k-good");
  assert.equal(g.box.reads, 1, "signerKeyId read count");
});

test("P8 getter on signerKeyId.issuerId (k-good, then k-other): rejection or the plain k-good result; the field is read once", () => {
  const g = flipping<unknown>("k-good", "k-other");
  const sk = Object.defineProperty({ keyVersion: 0 }, "issuerId", { get: g.get, enumerable: true });
  const got = outcome(() => P8({ ...p8Base(), signerKeyId: sk }));
  assert.ok(got.startsWith("REJECTED IdentityBindingError") || got === outcome(() => P8(p8Base())), got);
  assert.equal(g.box.reads, 1, "signerKeyId.issuerId read count");
});

test("P8 getter on signerKeyId.keyVersion (0, then 1): rejection or the plain result; the field is read once", () => {
  const g = flipping<unknown>(0, 1);
  const sk = Object.defineProperty({ issuerId: "k-good" }, "keyVersion", { get: g.get, enumerable: true });
  const got = outcome(() => P8({ ...p8Base(), signerKeyId: sk }));
  assert.ok(got.startsWith("REJECTED IdentityBindingError") || got === outcome(() => P8(p8Base())), got);
  assert.equal(g.box.reads, 1, "signerKeyId.keyVersion read count");
});

test("P8 getter on the trust-anchor bundle's bundleVersion (1, then 2; registry entry 2 revokes k-good): the plain bundle-1 result; read once", () => {
  const g = flipping<unknown>(1, 2);
  const b = withGetter(WIDE() as unknown as AnyReq, "bundleVersion", g.get);
  const got = outcome(() => P8({ ...p8Base(), trustAnchorBundle: b, registry: REG12() }));
  assert.equal(got, outcome(() => P8({ ...p8Base(), registry: REG12() })), "checked against bundle 1, decided against registry entry 2");
  assert.equal(g.box.reads, 1, "trustAnchorBundle.bundleVersion read count");
});

test("P7 getters on issuerId, keyVersion and signerKeyId: the plain result each time; every getter read once", () => {
  for (const [field, a, b] of [["issuerId", "k-good", "k-other"], ["keyVersion", 0, 1], ["signerKeyId", GOOD.id, OTHER.id]] as const) {
    const g = flipping<unknown>(a, b);
    const got = outcome(() => P7(withGetter(p7Base(), field, g.get)));
    assert.equal(got, outcome(() => P7(p7Base())), `P7 ${field}`);
    assert.equal(g.box.reads, 1, `P7 ${field} read count`);
  }
});

test("P7 getter on the trust-anchor bundle's bundleVersion (1, then 2): the plain result; read once", () => {
  const g = flipping<unknown>(1, 2);
  const b = withGetter(WIDE() as unknown as AnyReq, "bundleVersion", g.get);
  const got = outcome(() => P7({ ...p7Base(), trustAnchorBundle: b, registry: REG12() }));
  assert.equal(got, outcome(() => P7({ ...p7Base(), registry: REG12() })));
  assert.equal(g.box.reads, 1, "P7 trustAnchorBundle.bundleVersion read count");
});

test("P7 getter on the request's bundleVersion (1 on the binding read, then 2; entry 2 revokes k-good): the plain bundle-1 result; read once", () => {
  const g = flipping<unknown>(1, 2);
  const got = outcome(() => P7(withGetter({ ...p7Base(), registry: REG12() }, "bundleVersion", g.get)));
  assert.equal(got, outcome(() => P7({ ...p7Base(), registry: REG12() })), "bound to bundle 1, adjudicated against registry entry 2");
  assert.equal(g.box.reads, 1, "P7 bundleVersion read count");
});

// ------------------------------------------------------------------ a Proxy request that changes every field after N reads
const IDENTITY_FIELDS = ["requestVersion", "attestationBytes", "signerKeyId", "trustAnchorBundle", "trustAnchorVersion", "issuerId", "keyVersion", "registry", "bundleVersion", "nonceHex", "counter"];
function proxySweep(name: string, base: () => AnyReq, alt: AnyReq, run: (r: AnyReq) => unknown): void {
  for (let after = 0; after <= 40; after++) {
    let total = 0;
    const counts = new Map<string, number>(); const first = new Map<string, unknown>();
    const proxy = new Proxy(base(), {
      get(t, p, r) {
        if (typeof p !== "string") return Reflect.get(t, p, r);
        total += 1;
        const v = total > after && p in alt ? alt[p] : Reflect.get(t, p, r);
        counts.set(p, (counts.get(p) ?? 0) + 1);
        if (!first.has(p)) first.set(p, v);
        return v;
      },
    });
    const got = outcome(() => run(proxy));
    const ref = outcome(() => run(Object.freeze(Object.fromEntries(first))));
    assert.equal(got, ref, `${name}: Proxy switching after ${after} reads gave a result that no single plain request gives`);
    for (const f of IDENTITY_FIELDS) assert.ok((counts.get(f) ?? 0) <= 1, `${name}: after ${after}: ${f} read ${String(counts.get(f))} times`);
  }
}
test("P8 Proxy request switching every identity field to another valid identity after N reads (N = 0..40): never a mix; each field read at most once", () => {
  proxySweep("P8", p8Base, { requestVersion: 1, attestationBytes: receipt(OTHER), signerKeyId: OTHER.id, issuerId: "k-other", keyVersion: 0,
    trustAnchorBundle: bundleOf([GOOD, ROOT, OTHER], new Set([str(GOOD)])), trustAnchorVersion: "tav-2", registry: REG12() }, P8);
});
test("P7 Proxy request switching every identity field after N reads (N = 0..40): never a mix; each field read at most once", () => {
  proxySweep("P7", () => ({ ...p7Base(), registry: REG12() }), { attestationBytes: receipt(OTHER), signerKeyId: OTHER.id, issuerId: "k-other", keyVersion: 0,
    trustAnchorBundle: bundleOf([GOOD, ROOT, OTHER], new Set([str(GOOD)])), trustAnchorVersion: "tav-2", bundleVersion: 2, nonceHex: "11".repeat(16), counter: 7n }, P7);
});

// ------------------------------------------------------------------ mutation from inside a callback that runs during verification
// Callbacks a caller supplies that run during verification (items\1-callbacks.md): verificationContext.replayTracker
// .recordReplayAttempt, verificationContext.mlDsaVerifier (ML-DSA receipts only), and the methods of caller-supplied Map / Set
// objects (trustAnchorBundle.publicKeysByKeyId / revokedKeyIds, verificationContext.lastSeen*, P7 pastObservations /
// lastSeenCounterByKeyId). Getters and Proxy traps are covered above.
function mutateDuring(req: AnyReq, originalBytes: Uint8Array): () => void {
  return () => {
    req["issuerId"] = "k-other"; req["keyVersion"] = 0; req["signerKeyId"] = OTHER.id; req["trustAnchorVersion"] = "tav-X";
    req["trustAnchorBundle"] = bundleOf([GOOD, ROOT, OTHER], new Set([str(GOOD)])); req["registry"] = REG12();
    if ("bundleVersion" in req) req["bundleVersion"] = 2;
    originalBytes.fill(0);
  };
}
const accepting = (onCall: () => void = () => {}) => ({ recordReplayAttempt: () => { onCall(); return { accepted: true as const }; } });
for (const [name, base, run] of [["P8", p8Base, P8], ["P7", p7Base, P7]] as const) {
  test(`${name} replayTracker callback mutates the request and zeroes the caller's attestationBytes mid-verification: the clean result`, () => {
    const req = base(); const bytes = req["attestationBytes"] as Uint8Array;
    req["verificationContext"] = { replayMode: "strict", replayTracker: accepting(mutateDuring(req, bytes)) };
    let called = false;
    const tracker = accepting(() => { called = true; });
    const got = outcome(() => run(req));
    const ref = outcome(() => run({ ...base(), verificationContext: { replayMode: "strict", replayTracker: tracker } }));
    assert.equal(called, true, "the reference tracker was not called: the callback path was not exercised");
    assert.equal(bytes.every((x) => x === 0), true, "the mutation callback did not run");
    assert.equal(got, ref, `${name}: the callback's mutation reached the transcript, session or decision`);
    assert.match(got, /state=FINALIZED id=k-good:0/);
  });
}
// Updated in Phase 1 (A2): this test used to require that the Map subclass's overridden get() RAN and tampered with the request
// mid-verification. Since GREEN-12 / CONTINUOUS-2, copyMapOnce (src/identity-binding.ts) copies a genuine Map - a subclass included -
// with the built-in Map.prototype.forEach, so caller code on the Map never runs during verification. The tampering is PREVENTED,
// not survived; the test now proves exactly that, and its clean-result assertion is reached.
test("P8 caller-supplied publicKeysByKeyId Map subclass whose get() would mutate the request mid-verification: the override never runs, the request is not tampered, and the result is the clean result", () => {
  const req = p8Base(); const bytes = req["attestationBytes"] as Uint8Array; const before = Uint8Array.from(bytes);
  const mutate = mutateDuring(req, bytes);
  let overrideCalls = 0;
  class MutatingMap<K, V> extends Map<K, V> { override get(k: K): V | undefined { overrideCalls += 1; const v = super.get(k); mutate(); return v; } }
  const w = WIDE();
  req["trustAnchorBundle"] = { ...w, publicKeysByKeyId: new MutatingMap(w.publicKeysByKeyId!) };
  const got = outcome(() => P8(req));
  assert.equal(overrideCalls, 0, "the caller's overridden get() ran during verification");
  assert.deepEqual(bytes, before, "the caller's attestationBytes were changed during verification");
  assert.equal(got, outcome(() => P8(p8Base())), "the result differs from the clean result");
  assert.match(got, /state=FINALIZED id=k-good:0/);
});
// Phase 1 (B3): the clean-result check on its own, with its own setup and no setup assertions before it, so it always runs and
// reports independently of the tamper-prevention assertions in the test above.
test("P8 caller-supplied publicKeysByKeyId Map subclass with a tampering get(): the result is exactly the clean result (checked on its own)", () => {
  const req = p8Base(); const bytes = req["attestationBytes"] as Uint8Array;
  const mutate = mutateDuring(req, bytes);
  class MutatingMap<K, V> extends Map<K, V> { override get(k: K): V | undefined { const v = super.get(k); mutate(); return v; } }
  const w = WIDE();
  req["trustAnchorBundle"] = { ...w, publicKeysByKeyId: new MutatingMap(w.publicKeysByKeyId!) };
  const got = outcome(() => P8(req));
  assert.equal(got, outcome(() => P8(p8Base())), "the result differs from the clean result");
  assert.match(got, /state=FINALIZED id=k-good:0/);
});

// ------------------------------------------------------------------ positive control: a frozen ordinary request is unchanged
/** sha256 of the whole P7 positive-control response (J above), recorded on the unmodified dee3129 extraction. */
const P7_DEE3129 = "95225f57714696643a1500445d28612ea1f82fa4c63e483444c1dd5d89f74aa0";
test("positive control: frozen ordinary requests FINALIZE; P8 transcript, hash and session and the P7 response are byte-identical to dee3129", () => {
  const plain = (r: AnyReq): AnyReq => Object.freeze(r);
  const r1 = P8(plain({ requestVersion: 1, attestationBytes: receipt(GOOD), signerKeyId: GOOD.id, trustAnchorBundle: CLEAN(), trustAnchorVersion: "tav-1", issuerId: "k-good", keyVersion: 0 }));
  const r3 = P8(plain({ requestVersion: 1, attestationBytes: receipt(GOOD), signerKeyId: GOOD.id, trustAnchorBundle: CLEAN(), trustAnchorVersion: "tav-1", issuerId: "k-good", keyVersion: 0,
    registry: buildTrustAnchorRegistry([entry(CLEAN(), [node(ROOT), node(GOOD)])]) }));
  for (const r of [r1, r3]) {
    assert.equal(r.session.state, "FINALIZED");
    assert.equal(r.session.transcriptHash, "ed3f40cb8b963e7e13e7109239b30d57e47d22b519900d70c52e435ce347ffa3");
    assert.equal(sha(r.serializedTranscriptHex), "28399613c65b85c331abe6c808ca8c9cb5a717f1aa62b7e0098161356a23dc19");
  }
  assert.equal(sha(JSON.stringify(r1.session)), "ceaf703e8e46fc9b42b4603f3eb1af55e4ea97798f69cf2be60789d9642cd1c2");
  assert.equal(sha(JSON.stringify(r3.session)), "084d0d689c5cbf2e4f15532ca41330d13ce1b69a99e65bc04b96aca335f8e791");
  const op = P7(plain(p7Base()));
  assert.equal(op.executionState, "FINALIZED");
  assert.equal(sha(J(op)), P7_DEE3129, `P7 response digest ${sha(J(op))}`);
});
