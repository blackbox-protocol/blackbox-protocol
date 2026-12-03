// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol.
// W1g TEST (new): two-tier Ed25519 signer trust (src/signer-trust.ts, internal). All keys are deterministic
// TEST keys derived in this file; no production key and no network is used.
import { test } from "node:test";
import assert from "node:assert/strict";

import { cborDecode, cborEncodeDeterministic, ed25519PublicKey, ed25519Sign, sha256 } from "../src/primitives.ts";
import { issueAttestation } from "../src/issuer.ts";
import { createInMemoryReplayTracker } from "../src/replay-tracker.ts";
import { verifyAttestation } from "../src/verifier.ts";
import {
  encodeTrustBundlePayload, isKeyIdString, keyIdOf, resolveSigner, signTrustBundle, verifyReceiptUnderRoot,
  verifyTrustBundle, SIGNER_TRUST_POLICY_ID, TRUST_BUNDLE_FORMAT, SIGNED_TRUST_BUNDLE_TAG,
} from "../src/signer-trust.ts";
import type { SignerTrustConfig, TrustBundle } from "../src/signer-trust.ts";

interface K { sk: Uint8Array; pk: Uint8Array; id: string }
function k(label: string): K {
  const sk = sha256(new TextEncoder().encode(`w1g-signer-trust-TEST-${label}`));
  const pk = ed25519PublicKey(sk);
  return { sk, pk, id: keyIdOf(pk) };
}
const ROOT = k("root"); const SIGNER = k("signer-a"); const SIGNER_B = k("signer-b"); const ATTACKER = k("attacker"); const OTHER_ROOT = k("other-root");
const NOW = "2026-11-14T12:00:00Z";

function bundle(over: Partial<TrustBundle> = {}): TrustBundle {
  return { format: TRUST_BUNDLE_FORMAT, policyId: SIGNER_TRUST_POLICY_ID, rootKeyId: ROOT.id, rootVersion: 1, bundleVersion: 1,
    issuedAt: "2026-11-14T00:00:00Z", expiresAt: "2027-11-14T00:00:00Z",
    signers: [{ keyId: SIGNER.id, publicKey: SIGNER.pk, notBefore: "2026-11-14T00:00:00Z", notAfter: "2027-11-14T00:00:00Z" }],
    revokedKeyIds: [], ...over };
}
const cfg = (over: Partial<SignerTrustConfig> = {}): SignerTrustConfig =>
  ({ trustedRootPublicKey: ROOT.pk, expectedRootKeyId: ROOT.id, minBundleVersion: 1, now: NOW, ...over });
const signed = (b: TrustBundle = bundle(), root: Uint8Array = ROOT.sk) => signTrustBundle(b, root);

/** Sign an arbitrary payload map with the root (to build structurally malformed but root-signed bundles). */
function signRaw(payload: Uint8Array, root: Uint8Array = ROOT.sk): Uint8Array {
  const dom = new TextEncoder().encode("BB-TRUST-BUNDLE-SIG-1\u0000");
  const msg = new Uint8Array(dom.length + payload.length); msg.set(dom); msg.set(payload, dom.length);
  return cborEncodeDeterministic([SIGNED_TRUST_BUNDLE_TAG, payload, ed25519Sign(msg, root)]);
}
function payloadMap(b: TrustBundle = bundle()): Map<string, unknown> {
  return cborDecode(encodeTrustBundlePayload(b)) as Map<string, unknown>;
}

let counter = 0n;
function receipt(signer: K, opts: { issuerId?: string; signWith?: Uint8Array; keyVersion?: number; timestamp?: string; bundleVersion?: number } = {}): Uint8Array {
  counter++;
  const nonce = new Uint8Array(16); nonce[0] = 0x9e; nonce[15] = Number(counter & 0xffn); nonce[14] = Number((counter >> 8n) & 0xffn);
  return issueAttestation({ issuerId: opts.issuerId ?? signer.id, keyVersion: opts.keyVersion ?? 0, secretKey: opts.signWith ?? signer.sk,
    publicKey: signer.pk, nonce, counter, timestamp: opts.timestamp ?? NOW, bundleVersion: opts.bundleVersion ?? 1, streamId: "w1g-stream",
    payload: new TextEncoder().encode("w1g synthetic receipt payload") });
}
const ctx = () => ({ replayTracker: createInMemoryReplayTracker(), replayMode: "strict" as const });

test("W1G-01 valid authorized receipt signer -> ACCEPT (bundle under configured root, full core verification)", () => {
  const r = verifyReceiptUnderRoot(receipt(SIGNER), signed(), cfg(), ctx());
  assert.equal(r.code, "ACCEPT", r.detail);
  assert.equal(r.ok, true);
  assert.equal(r.verification?.composite, true);
  assert.deepEqual(r.coreBundle?.authorizedIssuers, [{ issuerId: SIGNER.id, keyVersion: 0 }]);
});

test("W1G-02 unknown signer -> REJECT UNKNOWN_SIGNER", () => {
  assert.equal(verifyReceiptUnderRoot(receipt(SIGNER_B), signed(), cfg(), ctx()).code, "UNKNOWN_SIGNER");
});

test("W1G-03 expired signer (now or receipt time past not_after) -> REJECT SIGNER_EXPIRED; not yet valid -> SIGNER_NOT_YET_VALID", () => {
  const short = bundle({ signers: [{ keyId: SIGNER.id, publicKey: SIGNER.pk, notBefore: "2026-01-01T00:00:00Z", notAfter: "2026-11-14T11:00:00Z" }] });
  assert.equal(verifyReceiptUnderRoot(receipt(SIGNER), signed(short), cfg(), ctx()).code, "SIGNER_EXPIRED");
  assert.equal(resolveSigner(signed(), cfg(), SIGNER.id, "2027-11-14T00:00:00.5Z").code, "SIGNER_EXPIRED", "boundary second counts as expired");
  const late = bundle({ signers: [{ keyId: SIGNER.id, publicKey: SIGNER.pk, notBefore: "2026-11-15T00:00:00Z", notAfter: "2027-11-15T00:00:00Z" }] });
  assert.equal(verifyReceiptUnderRoot(receipt(SIGNER), signed(late), cfg(), ctx()).code, "SIGNER_NOT_YET_VALID");
});

test("W1G-04 revoked signer -> REJECT SIGNER_REVOKED (listed signer is not authorized when revoked)", () => {
  const b = bundle({ bundleVersion: 2, revokedKeyIds: [SIGNER.id] });
  assert.equal(verifyReceiptUnderRoot(receipt(SIGNER, { bundleVersion: 2 }), signed(b), cfg(), ctx()).code, "SIGNER_REVOKED");
});

test("W1G-05 incorrect signing key (claims the signer's key ID, signed with another key) -> REJECT", () => {
  const r = verifyReceiptUnderRoot(receipt(SIGNER, { signWith: ATTACKER.sk }), signed(), cfg(), ctx());
  assert.equal(r.code, "RECEIPT_VERIFICATION_FAILED");
  assert.equal(r.verification?.axes.cryptographic, false);
});

test("W1G-06 missing trust bundle -> REJECT TRUST_BUNDLE_MISSING", () => {
  for (const m of [null, undefined, new Uint8Array()]) assert.equal(verifyReceiptUnderRoot(receipt(SIGNER), m, cfg(), ctx()).code, "TRUST_BUNDLE_MISSING");
});

test("W1G-07 tampered trust bundle (payload byte, signature byte, re-encoded payload) -> REJECT TRUST_BUNDLE_SIGNATURE_INVALID", () => {
  const s = signed();
  const outer = cborDecode(s) as [string, Uint8Array, Uint8Array];
  const p = new Uint8Array(outer[1]); p[p.length - 3] = (p[p.length - 3] as number) ^ 0x01;
  assert.equal(verifyTrustBundle(cborEncodeDeterministic([outer[0], p, outer[2]]), cfg()).code, "TRUST_BUNDLE_SIGNATURE_INVALID");
  const sig = new Uint8Array(outer[2]); sig[10] = (sig[10] as number) ^ 0x80;
  assert.equal(verifyTrustBundle(cborEncodeDeterministic([outer[0], outer[1], sig]), cfg()).code, "TRUST_BUNDLE_SIGNATURE_INVALID");
  const added = encodeTrustBundlePayload(bundle({ signers: [...bundle().signers, { keyId: ATTACKER.id, publicKey: ATTACKER.pk, notBefore: "2026-11-14T00:00:00Z", notAfter: "2027-11-14T00:00:00Z" }] }));
  assert.equal(verifyTrustBundle(cborEncodeDeterministic([outer[0], added, outer[2]]), cfg()).code, "TRUST_BUNDLE_SIGNATURE_INVALID", "signer injection without root signature");
  assert.equal(verifyTrustBundle(new Uint8Array([0x83, 0x01]), cfg()).code, "TRUST_BUNDLE_MALFORMED");
});

test("W1G-08 bundle signed by a non-root key -> REJECT TRUST_BUNDLE_SIGNATURE_INVALID", () => {
  assert.equal(verifyReceiptUnderRoot(receipt(SIGNER), signed(bundle(), ATTACKER.sk), cfg(), ctx()).code, "TRUST_BUNDLE_SIGNATURE_INVALID");
});

test("W1G-09 wrong configured root anchor or substituted root -> REJECT", () => {
  // Verifier configured with another root: the real bundle does not check.
  assert.equal(verifyTrustBundle(signed(), cfg({ trustedRootPublicKey: OTHER_ROOT.pk, expectedRootKeyId: OTHER_ROOT.id })).code, "TRUST_BUNDLE_SIGNATURE_INVALID");
  // Configured key and configured fingerprint disagree.
  assert.equal(verifyTrustBundle(signed(), cfg({ expectedRootKeyId: OTHER_ROOT.id })).code, "ROOT_FINGERPRINT_MISMATCH");
  // Attacker bundle naming the attacker's own root: never accepted, the configured root is the only anchor.
  const sub = signed(bundle({ rootKeyId: ATTACKER.id, signers: [{ keyId: ATTACKER.id, publicKey: ATTACKER.pk, notBefore: "2026-11-14T00:00:00Z", notAfter: "2027-11-14T00:00:00Z" }] }), ATTACKER.sk);
  assert.equal(verifyReceiptUnderRoot(receipt(ATTACKER), sub, cfg(), ctx()).code, "TRUST_BUNDLE_SIGNATURE_INVALID");
  // Root-signed bundle that names another root key ID.
  assert.equal(verifyTrustBundle(signed(bundle({ rootKeyId: OTHER_ROOT.id })), cfg()).code, "TRUST_BUNDLE_ROOT_MISMATCH");
  // Invalid configuration.
  assert.equal(verifyTrustBundle(signed(), cfg({ trustedRootPublicKey: new Uint8Array(31) })).code, "CONFIG_INVALID");
  assert.equal(verifyTrustBundle(signed(), cfg({ now: "2026-11-14 12:00:00" })).code, "CONFIG_INVALID");
});

test("W1G-10 malformed or missing revocation evidence -> REJECT", () => {
  const missing = payloadMap(); missing.delete("revoked_key_ids");
  assert.equal(verifyTrustBundle(signRaw(cborEncodeDeterministic(missing as never)), cfg()).code, "REVOCATION_EVIDENCE_MISSING");
  for (const bad of [["NOT-HEX"], [SIGNER.id.toUpperCase()], [7], new Map([["a", 1]]), "none", null]) {
    const m = payloadMap(); m.set("revoked_key_ids", bad);
    assert.equal(verifyTrustBundle(signRaw(cborEncodeDeterministic(m as never)), cfg()).code, "REVOCATION_EVIDENCE_INVALID", JSON.stringify(bad));
  }
});

test("W1G-11 expired or not-yet-valid trust bundle -> REJECT", () => {
  assert.equal(verifyTrustBundle(signed(), cfg({ now: "2027-11-14T00:00:00Z" })).code, "TRUST_BUNDLE_EXPIRED");
  assert.equal(verifyTrustBundle(signed(), cfg({ now: "2026-11-13T23:59:59Z" })).code, "TRUST_BUNDLE_NOT_YET_VALID");
});

test("W1G-12 bundle rollback below the configured minimum version -> REJECT TRUST_BUNDLE_ROLLBACK", () => {
  assert.equal(verifyTrustBundle(signed(bundle({ bundleVersion: 1 })), cfg({ minBundleVersion: 2 })).code, "TRUST_BUNDLE_ROLLBACK");
  assert.equal(verifyTrustBundle(signed(bundle({ bundleVersion: 2 })), cfg({ minBundleVersion: 2 })).code, "ACCEPT");
});

test("W1G-13 signer key ID mismatch -> REJECT (bundle entry, receipt issuer form, key version)", () => {
  const m = payloadMap();
  const s0 = (m.get("signers") as Array<Map<string, unknown>>)[0] as Map<string, unknown>;
  s0.set("key_id", SIGNER_B.id); // key_id of another key, public key of SIGNER
  assert.equal(verifyTrustBundle(signRaw(cborEncodeDeterministic(m as never)), cfg()).code, "SIGNER_KEY_ID_MISMATCH");
  assert.equal(verifyReceiptUnderRoot(receipt(SIGNER, { issuerId: "signer-a" }), signed(), cfg(), ctx()).code, "UNKNOWN_SIGNER");
  assert.equal(verifyReceiptUnderRoot(receipt(SIGNER, { issuerId: SIGNER.id.toUpperCase() }), signed(), cfg(), ctx()).code, "UNKNOWN_SIGNER");
  assert.equal(verifyReceiptUnderRoot(receipt(SIGNER, { keyVersion: 1 }), signed(), cfg(), ctx()).code, "RECEIPT_MALFORMED");
});

test("W1G-14 public-key encoding and canonicalization consistency", () => {
  // Key ID = lowercase hex SHA-256 of the raw 32-byte key.
  const hex = Array.from(sha256(SIGNER.pk), (b) => b.toString(16).padStart(2, "0")).join("");
  assert.equal(SIGNER.id, hex);
  assert.equal(isKeyIdString(SIGNER.id), true);
  assert.equal(isKeyIdString(SIGNER.id.toUpperCase()), false);
  assert.equal(isKeyIdString(`0x${SIGNER.id}`), false);
  assert.throws(() => keyIdOf(new Uint8Array(33)));
  // Deterministic payload: same bundle, same bytes; the decoded payload re-encodes to the same bytes.
  const a = encodeTrustBundlePayload(bundle()); const b = encodeTrustBundlePayload(bundle());
  assert.deepEqual(a, b);
  assert.deepEqual(cborEncodeDeterministic(cborDecode(a) as never), a);
  // Unknown field, wrong-length public key, bad time format: malformed even when root-signed.
  const extra = payloadMap(); extra.set("note", "x");
  assert.equal(verifyTrustBundle(signRaw(cborEncodeDeterministic(extra as never)), cfg()).code, "TRUST_BUNDLE_MALFORMED");
  const shortPk = payloadMap(); (shortPk.get("signers") as Array<Map<string, unknown>>)[0]?.set("public_key", new Uint8Array(31));
  assert.equal(verifyTrustBundle(signRaw(cborEncodeDeterministic(shortPk as never)), cfg()).code, "TRUST_BUNDLE_MALFORMED");
  const badTime = payloadMap(); badTime.set("expires_at", "2027-11-14T00:00:00.000Z");
  assert.equal(verifyTrustBundle(signRaw(cborEncodeDeterministic(badTime as never)), cfg()).code, "TRUST_BUNDLE_MALFORMED");
  const pol = signed(bundle({ policyId: "other-policy" }));
  assert.equal(verifyTrustBundle(pol, cfg()).code, "TRUST_BUNDLE_POLICY_MISMATCH");
});

test("W1G-15 key-map membership is not authorization; the root key cannot sign receipts", () => {
  // Core W1 rule: a key present only in publicKeysByKeyId does not authorize.
  const r = receipt(SIGNER);
  const v = verifyAttestation(r, { issuerId: SIGNER.id, keyVersion: 0 }, { bundleVersion: 1, authorizedIssuers: [],
    publicKeysByKeyId: new Map([[`${SIGNER.id}:0`, SIGNER.pk]]), revokedKeyIds: new Set<string>() }, ctx());
  assert.equal(v.axes.authorization, false);
  // The root is not a receipt signer unless the root lists itself (it does not).
  assert.equal(verifyReceiptUnderRoot(receipt(ROOT), signed(), cfg(), ctx()).code, "UNKNOWN_SIGNER");
});

test("W1G-16 rotation: bundle v2 adds signer B and revokes A; v1 is then refused as rollback", () => {
  const v2 = signed(bundle({ bundleVersion: 2, signers: [...bundle().signers, { keyId: SIGNER_B.id, publicKey: SIGNER_B.pk, notBefore: "2026-11-14T00:00:00Z", notAfter: "2027-11-14T00:00:00Z" }], revokedKeyIds: [SIGNER.id] }));
  const c2 = cfg({ minBundleVersion: 2 });
  assert.equal(verifyReceiptUnderRoot(receipt(SIGNER_B, { bundleVersion: 2 }), v2, c2, ctx()).code, "ACCEPT");
  assert.equal(verifyReceiptUnderRoot(receipt(SIGNER_B, { bundleVersion: 1 }), v2, c2, ctx()).code, "RECEIPT_BUNDLE_VERSION_MISMATCH",
    "a receipt is bound to the bundle version it was issued under");
  assert.equal(verifyReceiptUnderRoot(receipt(SIGNER, { bundleVersion: 2 }), v2, c2, ctx()).code, "SIGNER_REVOKED");
  assert.equal(verifyReceiptUnderRoot(receipt(SIGNER), signed(), c2, ctx()).code, "TRUST_BUNDLE_ROLLBACK");
});

test("W1G-17 replay behavior unchanged: the same receipt twice under one strict tracker is refused the second time", () => {
  const c = ctx(); const r = receipt(SIGNER);
  assert.equal(verifyReceiptUnderRoot(r, signed(), cfg(), c).code, "ACCEPT");
  assert.equal(verifyReceiptUnderRoot(r, signed(), cfg(), c).code, "RECEIPT_VERIFICATION_FAILED");
});
