// v2 (v1 kept): RB1-NEG-TAMPER now requires SIGNATURE_INVALID so it cannot pass merely because the tag is refused.
// PROPOSED TEST, NOT EXECUTED, NOT PUBLISHED. Needs the Stage D clearance of its exact bytes.
// R-REPAIR-CORE-TESTS v1. The SAME bytes are copied into packages/core/tests/ of the base tree (expected: the
// B-tests FAIL, compatibility tests PASS) and of the candidate tree (expected: all PASS). Pre-registered in
// runtime-design/R-PLAN-EXPECTATIONS.tsv before any run. Synthetic keys only.
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  buildCoseSign1,
  cborDecode,
  CborDeterministicError,
  createInMemoryReplayTracker,
  ed25519PublicKey,
  parseCoseSign1,
  serializeKeyId,
  verifyAttestation,
  verifyMultiSignerReceipt,
} from "../src/index.ts";
import type { KeyId, TrustAnchorBundle } from "../src/index.ts";
import { cosignAttestation, issueAttestation, issueMultiSignerAttestation } from "../src/index.ts";

function secret(seed: number): Uint8Array {
  const k = new Uint8Array(32);
  for (let i = 0; i < 32; i++) k[i] = (seed + i + 1) & 0xff;
  return k;
}
function nonce(seed: number): Uint8Array {
  const n = new Uint8Array(16);
  for (let i = 0; i < 16; i++) n[i] = (seed * 13 + i + 7) & 0xff;
  return n;
}
interface Key { secretKey: Uint8Array; publicKey: Uint8Array; keyId: KeyId }
function key(seed: number, issuerId: string): Key {
  const secretKey = secret(seed);
  return { secretKey, publicKey: ed25519PublicKey(secretKey), keyId: { issuerId, keyVersion: 0 } };
}
function bundle(keys: Key[], opts: { revoked?: string[]; authorized?: Key[] } = {}): TrustAnchorBundle {
  const m = new Map<string, Uint8Array>();
  for (const k of keys) m.set(serializeKeyId(k.keyId), k.publicKey);
  return {
    bundleVersion: 0,
    authorizedIssuers: (opts.authorized ?? keys).map((k) => k.keyId),
    publicKeysByKeyId: m,
    revokedKeyIds: new Set<string>(opts.revoked ?? []),
  };
}
function receipt(k: Key, extra: { streamId?: string; counter?: bigint; nonceSeed?: number } = {}): Uint8Array {
  return issueAttestation({
    issuerId: k.keyId.issuerId, keyVersion: 0, secretKey: k.secretKey, publicKey: k.publicKey,
    nonce: nonce(extra.nonceSeed ?? 1), counter: extra.counter ?? 5n, timestamp: "2026-06-01T00:00:00Z",
    bundleVersion: 0, payload: new Uint8Array([1, 2, 3]), streamId: extra.streamId ?? "rr-default",
  });
}
function tag18(b: Uint8Array): Uint8Array { const o = new Uint8Array(b.length + 1); o[0] = 0xd2; o.set(b, 1); return o; }
function scopeOf(k: Key, streamId: string) { return { issuerKeyId: k.keyId, streamId } as const; }

// ---- B.1 tag 18 profile ------------------------------------------------------------------------------------------
test("RB1-COMPAT untagged receipt verifies under the default profile", () => {
  const k = key(1, "iss"); assert.equal(verifyAttestation(receipt(k), k.keyId, bundle([k])).composite, true);
});
test("RB1-NEG-DEFAULT tagged receipt is refused under the default profile (no silent acceptance)", () => {
  const k = key(1, "iss"); assert.equal(verifyAttestation(tag18(receipt(k)), k.keyId, bundle([k])).composite, false);
});
test("RB1-N tagged receipt verifies when the profile permits tagged-or-untagged", () => {
  const k = key(1, "iss");
  const r = verifyAttestation(tag18(receipt(k)), k.keyId, bundle([k]), { coseTagPolicy: "tagged-or-untagged" } as never);
  assert.equal(r.composite, true);
});
test("RB1-N2 untagged receipt still verifies under tagged-or-untagged", () => {
  const k = key(1, "iss");
  assert.equal(verifyAttestation(receipt(k), k.keyId, bundle([k]), { coseTagPolicy: "tagged-or-untagged" } as never).composite, true);
});
test("RB1-NEG-TAGGED-ONLY untagged receipt is refused where a tag is required", () => {
  const k = key(1, "iss");
  assert.equal(verifyAttestation(receipt(k), k.keyId, bundle([k]), { coseTagPolicy: "tagged-only" } as never).composite, false);
});
test("RB1-NEG-TAMPER tampered tagged receipt fails the cryptographic axis", () => {
  const k = key(1, "iss"); const t = tag18(receipt(k)); t[t.length - 1] = (t[t.length - 1] as number) ^ 1;
  const r = verifyAttestation(t, k.keyId, bundle([k]), { coseTagPolicy: "tagged-or-untagged" } as never);
  assert.equal(r.axes.cryptographic, false); assert.equal(r.composite, false);
  assert.ok(r.perAxisErrors.some((e) => e.code === "SIGNATURE_INVALID"), "failure must be the signature, not the envelope parse");
});
test("RB1-NEG-DOUBLE-TAG a doubled tag is refused", () => {
  const k = key(1, "iss"); const t = tag18(tag18(receipt(k)));
  assert.equal(verifyAttestation(t, k.keyId, bundle([k]), { coseTagPolicy: "tagged-or-untagged" } as never).composite, false);
});
test("RB1-BUILD emitTag18 prefixes the tag byte and round-trips under tagged-only", () => {
  const k = key(1, "iss"); const plain = receipt(k);
  const e = parseCoseSign1(plain);
  const build = buildCoseSign1 as unknown as (p: Uint8Array, pl: Uint8Array, s: Uint8Array, o?: { emitTag18?: boolean }) => Uint8Array;
  const t = build(e.protectedHeaders, e.payload, e.signature, { emitTag18: true });
  assert.equal(t[0], 0xd2, "tag byte");
  assert.deepEqual(Array.from(t), Array.from(tag18(plain)));
  assert.equal(verifyAttestation(t, k.keyId, bundle([k]), { coseTagPolicy: "tagged-only" } as never).composite, true);
});

// ---- B.2 cborDecode structured errors ---------------------------------------------------------------------------
function expectStructured(bytes: unknown, label: string): void {
  assert.throws(() => cborDecode(bytes as Uint8Array), (e: unknown) => e instanceof CborDeterministicError, label);
}
test("RB2-N invalid UTF-8 text string gives CborDeterministicError, not TypeError", () => {
  expectStructured(Uint8Array.from([0x62, 0xc3, 0x28]), "invalid utf-8");
});
test("RB2-L truncated, indefinite, huge count, depth bomb all give structured errors", () => {
  expectStructured(Uint8Array.from([0x83, 0x01]), "truncated array");
  expectStructured(Uint8Array.from([0x5f, 0x41, 0x00, 0xff]), "indefinite bytes");
  expectStructured(Uint8Array.from([0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]), "huge array count");
  expectStructured(new Uint8Array(5000).fill(0x81), "depth bomb");
});
test("RB2-NEG wrong input types give a structured error", () => {
  expectStructured(null, "null"); expectStructured("abc", "string"); expectStructured(undefined, "undefined");
});
test("RB2-FUZZ 5000 seeded random inputs: only a value or CborDeterministicError ever escapes", () => {
  let s = 0x2545f491 >>> 0; const next = () => { s ^= s << 13; s >>>= 0; s ^= s >>> 17; s ^= s << 5; s >>>= 0; return s; };
  let other = 0; const kinds = new Map<string, number>();
  for (let i = 0; i < 5000; i++) {
    const len = next() % 65; const b = new Uint8Array(len); for (let j = 0; j < len; j++) b[j] = next() & 0xff;
    try { cborDecode(b); } catch (e) { if (!(e instanceof CborDeterministicError)) { other++; const n = (e as Error)?.constructor?.name ?? "?"; kinds.set(n, (kinds.get(n) ?? 0) + 1); } }
  }
  console.log("RB2-FUZZ other_class_errors=" + other + " kinds=" + JSON.stringify([...kinds]));
  assert.equal(other, 0);
});

// ---- B.5 failed local axes must not consume replay state ----------------------------------------------------------
test("RB5-N revoked key: receipt fails and the tracker is NOT consumed (nonce still available afterwards)", () => {
  const k = key(2, "iss"); const tr = createInMemoryReplayTracker();
  const r = receipt(k, { streamId: "s1" });
  const res = verifyAttestation(r, k.keyId, bundle([k], { revoked: [serializeKeyId(k.keyId)] }), { replayTracker: tr, replayMode: "strict" });
  assert.equal(res.composite, false); assert.equal(res.axes.revocation, false);
  assert.equal(tr.recordReplayAttempt(scopeOf(k, "s1"), nonce(1), 5n).accepted, true, "nonce must still be free");
});
test("RB5-N2 unauthorized issuer (key present, issuer not authorized): not consumed", () => {
  const k = key(3, "iss"); const tr = createInMemoryReplayTracker();
  const res = verifyAttestation(receipt(k, { streamId: "s2" }), k.keyId, bundle([k], { authorized: [] }), { replayTracker: tr, replayMode: "strict" });
  assert.equal(res.axes.authorization, false);
  assert.equal(tr.recordReplayAttempt(scopeOf(k, "s2"), nonce(1), 5n).accepted, true);
});
test("RB5-N3 temporal regression (lastSeen counter): not consumed", () => {
  const k = key(4, "iss"); const tr = createInMemoryReplayTracker();
  const res = verifyAttestation(receipt(k, { streamId: "s3" }), k.keyId, bundle([k]),
    { replayTracker: tr, replayMode: "strict", lastSeenCounterByKeyId: new Map([[serializeKeyId(k.keyId), 9n]]) });
  assert.equal(res.axes.temporal, false);
  assert.equal(tr.recordReplayAttempt(scopeOf(k, "s3"), nonce(1), 5n).accepted, true);
});
test("RB5-L interleave: rejected attempt first, then the authorized one succeeds on replay axis", () => {
  const k = key(5, "iss"); const tr = createInMemoryReplayTracker(); const r = receipt(k, { streamId: "s4" });
  verifyAttestation(r, k.keyId, bundle([k], { revoked: [serializeKeyId(k.keyId)] }), { replayTracker: tr, replayMode: "strict" });
  const ok = verifyAttestation(r, k.keyId, bundle([k]), { replayTracker: tr, replayMode: "strict" });
  assert.equal(ok.axes.replay, true); assert.equal(ok.composite, true);
  const again = verifyAttestation(r, k.keyId, bundle([k]), { replayTracker: tr, replayMode: "strict" });
  assert.equal(again.axes.replay, false, "second authorized use of the same nonce is a replay");
});
test("RB5-NEG failed signature still never consumes (earlier guarantee kept)", () => {
  const k = key(6, "iss"); const tr = createInMemoryReplayTracker(); const t = receipt(k, { streamId: "s5" }); t[t.length - 1] = (t[t.length - 1] as number) ^ 1;
  verifyAttestation(t, k.keyId, bundle([k]), { replayTracker: tr, replayMode: "strict" });
  assert.equal(tr.recordReplayAttempt(scopeOf(k, "s5"), nonce(1), 5n).accepted, true);
});
test("RB5-OPTOUT replayConsumption=after-signature-and-schema restores the earlier behavior (candidate only)", () => {
  const k = key(7, "iss"); const tr = createInMemoryReplayTracker();
  verifyAttestation(receipt(k, { streamId: "s6" }), k.keyId, bundle([k], { revoked: [serializeKeyId(k.keyId)] }),
    { replayTracker: tr, replayMode: "strict", replayConsumption: "after-signature-and-schema" } as never);
  assert.equal(tr.recordReplayAttempt(scopeOf(k, "s6"), nonce(1), 5n).accepted, false, "consumed under the opt-out");
});

// ---- B.6 multi-signer revocation ----------------------------------------------------------------------------------
function multi(body: Key, co: Key[]): Uint8Array {
  return issueMultiSignerAttestation({
    issuerId: body.keyId.issuerId, keyVersion: 0, secretKey: body.secretKey, publicKey: body.publicKey, nonce: nonce(9), counter: 0n,
    timestamp: "2026-06-01T00:00:00Z", bundleVersion: 0, payload: new Uint8Array([1]), streamId: "rr-multi",
    cosigners: co.map((c) => ({ issuerId: c.keyId.issuerId, keyVersion: 0, secretKey: c.secretKey, publicKey: c.publicKey })),
  });
}
test("RB6-COMPAT no revocation: body + 2 cosigners verify", () => {
  const b = key(10, "body"), c1 = key(11, "co-a"), c2 = key(12, "co-b");
  assert.equal(verifyMultiSignerReceipt(multi(b, [c1, c2]), bundle([b, c1, c2])).composite, true);
});
test("RB6-N revoked secondary signer fails the revocation axis and the composite", () => {
  const b = key(10, "body"), c1 = key(11, "co-a"), c2 = key(12, "co-b");
  const r = verifyMultiSignerReceipt(multi(b, [c1, c2]), bundle([b, c1, c2], { revoked: [serializeKeyId(c2.keyId)] }));
  assert.equal(r.revocation, false); assert.equal(r.composite, false);
  assert.ok(r.receiptPerAxisErrors.some((e) => e.axis === "revocation" && e.code === "KEY_REVOKED"));
});
test("RB6-L revoked body issuer fails (earlier behavior kept)", () => {
  const b = key(10, "body"), c1 = key(11, "co-a");
  const r = verifyMultiSignerReceipt(multi(b, [c1]), bundle([b, c1], { revoked: [serializeKeyId(b.keyId)] }));
  assert.equal(r.revocation, false); assert.equal(r.composite, false);
});
test("RB6-NEG key mismatch: a revocation entry for an unrelated key changes nothing", () => {
  const b = key(10, "body"), c1 = key(11, "co-a");
  assert.equal(verifyMultiSignerReceipt(multi(b, [c1]), bundle([b, c1], { revoked: ["other:0"] })).composite, true);
});
// TEST_CHANGED_BY_DECISION (R3). Old expectation (Owner decision was open): composite true when the revocation set is absent.
// Owner decision, launch note v2 section 1: "stale/missing revocation evidence cannot confirm authorization". New expectation:
// an absent revocation set cannot confirm the revocation axis, so the receipt fails closed; an explicit empty set is valid evidence.
test("RB6-MISSING revocation set absent: cannot confirm revocation (Owner decision: missing evidence fails closed)", () => {
  const b = key(10, "body"), c1 = key(11, "co-a"); const bd = bundle([b, c1]); const noRev: TrustAnchorBundle = { ...bd, revokedKeyIds: undefined };
  const r = verifyMultiSignerReceipt(multi(b, [c1]), noRev);
  assert.equal(r.revocation, false); assert.equal(r.composite, false);
});
test("RB6-EMPTY explicit empty revocation set is valid evidence: nothing revoked, composite true", () => {
  const b = key(10, "body"), c1 = key(11, "co-a");
  assert.equal(verifyMultiSignerReceipt(multi(b, [c1]), bundle([b, c1], { revoked: [] })).composite, true);
});
test("RB6-COSIGN cosign after creation, then revoke the cosigner: fails", () => {
  const b = key(10, "body"), c1 = key(11, "co-a"); const env = multi(b, []);
  const cs = cosignAttestation(env, { issuerId: c1.keyId.issuerId, keyVersion: 0, secretKey: c1.secretKey, publicKey: c1.publicKey });
  assert.equal(verifyMultiSignerReceipt(cs, bundle([b, c1])).composite, true);
  assert.equal(verifyMultiSignerReceipt(cs, bundle([b, c1], { revoked: [serializeKeyId(c1.keyId)] })).composite, false);
});
