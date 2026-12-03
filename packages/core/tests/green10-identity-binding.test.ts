// SPDX-License-Identifier: Apache-2.0
// GREEN-10 Item 1 (G9-12): the identity written into the transcript (and read by sessionAuthorityBasis) must be the identity whose
// key was checked. A request whose issuerId / keyVersion do not name exactly the key in signerKeyId is REJECTED before any
// transcript or session is built (typed IdentityBindingError), at the real entrypoints P8 runExternalVerificationContract and
// P7 runOperationalVerification. Written BEFORE the change and run on unmodified 000f40c first (logs\i1-baseline.txt); the new
// error type is recognised by name/code so that every row reports its own true baseline instead of the file failing to load.
// Synthetic keys only (derived in the test; no key file is read). Comparison rule: items\1-identity-formats.md.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import { ed25519PublicKey, issueAttestation, serializeKeyId } from "../src/index.ts";
import type { KeyId, TrustAnchorBundle } from "../src/index.ts";
import * as internal from "../src/internal.ts";
import { buildTrustAnchorRegistry, runExternalVerificationContract, runOperationalVerification } from "../src/internal.ts";
import type { IssuerAuthorityNode, VerificationSession } from "../src/internal.ts";

const lookup = internal as unknown as Record<string, unknown>;
const basisOf = (s: VerificationSession): string => (lookup["sessionAuthorityBasis"] as (s: VerificationSession) => string)(s);

const secret = (n: number): Uint8Array => new Uint8Array(32).map((_, i) => (i * 5 + n) & 0xff);
const nonce = (n: number): Uint8Array => new Uint8Array(16).map((_, i) => (i + n) & 0xff);
interface Key { readonly id: KeyId; readonly sk: Uint8Array; readonly pk: Uint8Array }
const key = (n: number, issuerId: string, keyVersion = 0): Key => { const sk = secret(n); return { id: { issuerId, keyVersion }, sk, pk: ed25519PublicKey(sk) }; };
// Same construction as GREEN-9's green9-external-revocation.test.ts (GOOD = secret(2) "k-good", ROOT = secret(3) "k-root"), so the
// positive control can be pinned to the transcript / session values recorded on unmodified code.
const GOOD = key(2, "k-good");
const ROOT = key(3, "k-root");
const OTHER = key(5, "k-other");       // a valid key, ACTIVE in the registry, in the request bundle
const REVK = key(6, "k-revoked");      // a valid key the registry and request bundle revoke
const UNKNOWN = key(7, "k-unknown");   // a key the bundle does not know
const GOOD_V1 = key(8, "k-good", 1);   // the same issuer, another key version
const BUNDLE_KEYS = [GOOD, ROOT, OTHER, REVK, GOOD_V1];
const str = (k: Key): string => serializeKeyId(k.id);
const bundle = (keys: Key[], revoked: Set<string>): TrustAnchorBundle => ({
  bundleVersion: 1, authorizedIssuers: keys.map((k) => k.id), publicKeysByKeyId: new Map(keys.map((k) => [str(k), k.pk])), revokedKeyIds: revoked,
});
const CLEAN = (): TrustAnchorBundle => bundle([GOOD, ROOT], new Set());
const WIDE = (): TrustAnchorBundle => bundle(BUNDLE_KEYS, new Set([str(REVK)]));
const node = (k: Key, status: "ACTIVE" | "REVOKED" = "ACTIVE", publicKeyHex = "00".repeat(32)): IssuerAuthorityNode =>
  ({ issuerId: k.id.issuerId, keyVersion: k.id.keyVersion, publicKeyHex, bundleVersion: 1, status });
const registry = (b: TrustAnchorBundle, nodes: IssuerAuthorityNode[]) => buildTrustAnchorRegistry([{
  bundle: b,
  edges: [...new Map(nodes.filter((n) => n.issuerId !== "k-root").map((n) => [`${n.issuerId}#${n.keyVersion}`, n])).values()]
    .map((n) => ({ parentIssuerId: "k-root", parentKeyVersion: 0, childIssuerId: n.issuerId, childKeyVersion: n.keyVersion, bundleVersion: 1 })),
  nodes, rootIssuerId: "k-root", rootKeyVersion: 0,
}]);
const receipt = (k: Key): Uint8Array => issueAttestation({
  issuerId: k.id.issuerId, keyVersion: k.id.keyVersion, secretKey: k.sk, publicKey: k.pk, nonce: nonce(90), counter: 1n,
  timestamp: "2026-06-01T00:00:00Z", bundleVersion: 1, payload: new Uint8Array([9]), streamId: "g9",
});
type Named = { readonly issuerId: unknown; readonly keyVersion: unknown };
function p8(signer: Key, signerKeyId: unknown, named: Named, reqBundle: TrustAnchorBundle, reg?: internal.TrustAnchorRegistry) {
  return runExternalVerificationContract({
    requestVersion: 1, attestationBytes: receipt(signer), signerKeyId: signerKeyId as KeyId, trustAnchorBundle: reqBundle, trustAnchorVersion: "tav-1",
    issuerId: named.issuerId as string, keyVersion: named.keyVersion as number, ...(reg === undefined ? {} : { registry: reg }),
  });
}
function p7(signer: Key, named: Named, reg: internal.TrustAnchorRegistry) {
  return runOperationalVerification({
    requestVersion: 1, attestationBytes: receipt(signer), signerKeyId: signer.id, trustAnchorBundle: WIDE(), trustAnchorVersion: "tav-1",
    issuerId: named.issuerId as string, keyVersion: named.keyVersion as number, registry: reg, bundleVersion: 1, nonceHex: "00".repeat(16), counter: 1n,
  });
}
/** The request must be REJECTED: no response (hence no transcript, no session), and the thrown error names the mismatch. */
function rejected(name: string, run: () => { session: VerificationSession }, code: string, field: string): void {
  let res: { session: VerificationSession } | undefined; let err: unknown;
  try { res = run(); } catch (e) { err = e; }
  assert.equal(res, undefined, `${name}: a response was produced (session state ${res?.session.state}, basis ${res === undefined ? "-" : basisOf(res.session)}, recorded identity ${res?.session.issuerId}:${String(res?.session.keyVersion)})`);
  const e = err as { name?: unknown; code?: unknown; field?: unknown; message?: unknown };
  assert.equal(e?.name, "IdentityBindingError", `${name}: thrown ${String(e?.name)}: ${String(e?.message)}`);
  assert.equal(e.code, code, `${name}: code`);
  assert.equal(e.field, field, `${name}: field`);
}
const sha = (s: string): string => createHash("sha256").update(s).digest("hex");
const id = (k: Key): Named => ({ issuerId: k.id.issuerId, keyVersion: k.id.keyVersion });
const REG_ALL = () => registry(WIDE(), [node(ROOT), node(GOOD), node(OTHER), node(GOOD_V1), node(REVK, "REVOKED")]);

// ------------------------------------------------------------------ P8 runExternalVerificationContract
test("P8 wrong issuerId (signed and checked with k-good:0, request names k-other:0's issuer at version 0): rejected, no session", () => {
  rejected("P8 wrong issuerId", () => p8(GOOD, GOOD.id, { issuerId: "k-other", keyVersion: 0 }, WIDE()), "IDENTITY_MISMATCH", "issuerId");
});

test("P8 wrong keyVersion (checked with k-good:0, request names k-good:1): rejected, no session", () => {
  rejected("P8 wrong keyVersion", () => p8(GOOD, GOOD.id, { issuerId: "k-good", keyVersion: 1 }, WIDE()), "IDENTITY_MISMATCH", "keyVersion");
});

test("P8 both swapped to another VALID key that is ACTIVE in the registry (k-other:0): rejected, never REGISTRY_BACKED", () => {
  // clean registry in which both keys resolve: the case that would be classified REGISTRY_BACKED as the WRONG key
  rejected("P8 swap to ACTIVE key, clean registry", () => p8(GOOD, GOOD.id, id(OTHER), WIDE(), registry(WIDE(), [node(ROOT), node(GOOD), node(OTHER)])), "IDENTITY_MISMATCH", "issuerId");
  rejected("P8 swap to ACTIVE key", () => p8(GOOD, GOOD.id, id(OTHER), WIDE(), REG_ALL()), "IDENTITY_MISMATCH", "issuerId");
});

test("P8 swapped to a REVOKED key (k-revoked:0): rejected", () => {
  rejected("P8 swap to REVOKED key", () => p8(GOOD, GOOD.id, id(REVK), WIDE(), REG_ALL()), "IDENTITY_MISMATCH", "issuerId");
});

test("P8 swapped to a key unknown to the bundle (k-unknown:0): rejected", () => {
  rejected("P8 swap to unknown key", () => p8(GOOD, GOOD.id, id(UNKNOWN), WIDE()), "IDENTITY_MISMATCH", "issuerId");
});

test("P8 registry where the NAMED key resolves and the checked key does not, and the reverse: both rejected", () => {
  const namedOnly = registry(WIDE(), [node(ROOT), node(OTHER)]);
  rejected("named resolves, checked does not", () => p8(GOOD, GOOD.id, id(OTHER), WIDE(), namedOnly), "IDENTITY_MISMATCH", "issuerId");
  const checkedOnly = registry(WIDE(), [node(ROOT), node(GOOD)]);
  rejected("checked resolves, named does not", () => p8(GOOD, GOOD.id, id(OTHER), WIDE(), checkedOnly), "IDENTITY_MISMATCH", "issuerId");
});

test("P8 duplicate / ambiguous registry records for the named key and for the checked key: rejected", () => {
  const dupNamed = registry(WIDE(), [node(ROOT), node(GOOD), node(OTHER, "ACTIVE", "00".repeat(32)), node(OTHER, "ACTIVE", "11".repeat(32))]);
  rejected("ambiguous named key", () => p8(GOOD, GOOD.id, id(OTHER), WIDE(), dupNamed), "IDENTITY_MISMATCH", "issuerId");
  const dupChecked = registry(WIDE(), [node(ROOT), node(OTHER), node(GOOD, "ACTIVE", "00".repeat(32)), node(GOOD, "ACTIVE", "11".repeat(32))]);
  rejected("ambiguous checked key", () => p8(GOOD, GOOD.id, id(OTHER), WIDE(), dupChecked), "IDENTITY_MISMATCH", "issuerId");
});

test("P8 concatenation-collision pairs are NOT treated as equal (issuerId 'a:1' + keyVersion 2 vs issuerId 'a' + keyVersion '1:2'; 'a1'+2 vs 'a'+12)", () => {
  const A12 = key(9, "a:1", 2);
  const b = bundle([A12, ROOT], new Set());
  const reg = registry(b, [node(ROOT), node(A12)]);
  // checked key a:1/2 (correct), request names issuer "a" with keyVersion "1:2" (a string at run time): both serialize to "a:1:2".
  rejected("request identity collides by concatenation", () => p8(A12, A12.id, { issuerId: "a", keyVersion: "1:2" }, b, reg), "REQUEST_IDENTITY_MALFORMED", "keyVersion");
  // signerKeyId given as issuer "a" with keyVersion "1:2" while the request names a:1/2.
  rejected("signerKeyId collides by concatenation", () => p8(A12, { issuerId: "a", keyVersion: "1:2" }, id(A12), b, reg), "SIGNER_KEY_ID_MALFORMED", "keyVersion");
  // separator-free concatenation would make "a1"+"2" equal "a"+"12"; typed comparison does not.
  const A1 = key(10, "a1", 2);
  rejected("a1/2 vs a/12", () => p8(A1, A1.id, { issuerId: "a", keyVersion: 12 }, bundle([A1, ROOT], new Set())), "IDENTITY_MISMATCH", "issuerId");
});

test("P8 no normalisation: trailing space, case and numeric string are mismatches, not equal", () => {
  rejected("trailing space", () => p8(GOOD, GOOD.id, { issuerId: "k-good ", keyVersion: 0 }, WIDE()), "IDENTITY_MISMATCH", "issuerId");
  rejected("case", () => p8(GOOD, GOOD.id, { issuerId: "K-GOOD", keyVersion: 0 }, WIDE()), "IDENTITY_MISMATCH", "issuerId");
  rejected("numeric string keyVersion", () => p8(GOOD, GOOD.id, { issuerId: "k-good", keyVersion: "0" }, WIDE()), "REQUEST_IDENTITY_MALFORMED", "keyVersion");
});

test("P8 positive control: an identity-consistent request is FINALIZED; transcript, hash and session byte-identical to the unmodified-code values", () => {
  const r1 = p8(GOOD, GOOD.id, id(GOOD), CLEAN());
  const r3 = p8(GOOD, GOOD.id, id(GOOD), CLEAN(), registry(CLEAN(), [node(ROOT), node(GOOD)]));
  for (const r of [r1, r3]) {
    assert.equal(r.session.state, "FINALIZED");
    assert.equal(r.session.transcriptHash, "ed3f40cb8b963e7e13e7109239b30d57e47d22b519900d70c52e435ce347ffa3");
    assert.equal(sha(r.serializedTranscriptHex), "28399613c65b85c331abe6c808ca8c9cb5a717f1aa62b7e0098161356a23dc19");
  }
  assert.equal(sha(JSON.stringify(r1.session)), "ceaf703e8e46fc9b42b4603f3eb1af55e4ea97798f69cf2be60789d9642cd1c2");
  assert.equal(sha(JSON.stringify(r3.session)), "084d0d689c5cbf2e4f15532ca41330d13ce1b69a99e65bc04b96aca335f8e791");
  assert.equal(basisOf(r3.session), "REGISTRY_BACKED");
});

// ------------------------------------------------------------------ P7 runOperationalVerification (same split, same rule)
test("P7 wrong issuerId / wrong keyVersion / swapped to an ACTIVE key: rejected, no transcript, no session", () => {
  rejected("P7 wrong issuerId", () => p7(GOOD, { issuerId: "k-other", keyVersion: 0 }, REG_ALL()), "IDENTITY_MISMATCH", "issuerId");
  rejected("P7 wrong keyVersion", () => p7(GOOD, { issuerId: "k-good", keyVersion: 1 }, REG_ALL()), "IDENTITY_MISMATCH", "keyVersion");
  rejected("P7 swap to ACTIVE key", () => p7(GOOD, id(OTHER), REG_ALL()), "IDENTITY_MISMATCH", "issuerId");
  rejected("P7 swap to REVOKED key", () => p7(GOOD, id(REVK), REG_ALL()), "IDENTITY_MISMATCH", "issuerId");
  rejected("P7 collision", () => p7(GOOD, { issuerId: "k-good", keyVersion: "0" }, REG_ALL()), "REQUEST_IDENTITY_MALFORMED", "keyVersion");
});

test("P7 positive control (clean registry): FINALIZED; transcript recorded as the checked key", () => {
  const reg = registry(WIDE(), [node(ROOT), node(GOOD)]);
  const op = runOperationalVerification({
    requestVersion: 1, attestationBytes: receipt(GOOD), signerKeyId: GOOD.id, trustAnchorBundle: WIDE(), trustAnchorVersion: "tav-1",
    issuerId: "k-good", keyVersion: 0, registry: reg, bundleVersion: 1, nonceHex: "00".repeat(16), counter: 1n,
  });
  assert.equal(op.verificationResult.composite, true);
  assert.equal(op.executionState, "FINALIZED");
  assert.equal(op.transcript.issuerId, "k-good");
  assert.equal(op.transcript.keyVersion, 0);
});

test("P7 bundle-version pair: req.bundleVersion must equal the checked bundle's bundleVersion; a different value is rejected, no session", () => {
  const reg2 = buildTrustAnchorRegistry([{ bundle: { ...WIDE(), bundleVersion: 2 }, nodes: [{ ...node(ROOT), bundleVersion: 2 }, { ...node(GOOD), bundleVersion: 2 }],
    edges: [{ parentIssuerId: "k-root", parentKeyVersion: 0, childIssuerId: "k-good", childKeyVersion: 0, bundleVersion: 2 }], rootIssuerId: "k-root", rootKeyVersion: 0 }]);
  let res: unknown; let err: unknown;
  try {
    res = runOperationalVerification({
      requestVersion: 1, attestationBytes: receipt(GOOD), signerKeyId: GOOD.id, trustAnchorBundle: WIDE(), trustAnchorVersion: "tav-1",
      issuerId: "k-good", keyVersion: 0, registry: reg2, bundleVersion: 2, nonceHex: "00".repeat(16), counter: 1n,
    });
  } catch (e) { err = e; }
  assert.equal(res === undefined ? undefined : (res as { executionState: string }).executionState, undefined,
    "a response was produced: checked against bundle 1, adjudicated against registry entry 2");
  assert.equal((err as { name?: string })?.name, "IdentityBindingError");
  assert.equal((err as { code?: string })?.code, "BUNDLE_VERSION_MISMATCH");
});

// ------------------------------------------------------------------ the shared function itself
test("shared rule sameKeyId: field-by-field on typed values; concatenation-collision pair and coerced values are not equal", () => {
  const f = lookup["sameKeyId"] as ((a: unknown, b: unknown) => boolean) | undefined;
  assert.equal(typeof f, "function", "sameKeyId is not exported from internal.ts");
  const same = f!;
  assert.equal(same({ issuerId: "a", keyVersion: 1 }, { issuerId: "a", keyVersion: 1 }), true);
  assert.equal(same({ issuerId: "a:1", keyVersion: 2 }, { issuerId: "a", keyVersion: "1:2" }), false);
  assert.equal(same({ issuerId: "a1", keyVersion: 2 }, { issuerId: "a", keyVersion: 12 }), false);
  assert.equal(same({ issuerId: "a", keyVersion: 1 }, { issuerId: "a", keyVersion: "1" }), false);
  assert.equal(same({ issuerId: "a", keyVersion: 1 }, { issuerId: "A", keyVersion: 1 }), false);
  assert.equal(same({ issuerId: "a", keyVersion: 1 }, { issuerId: "a ", keyVersion: 1 }), false);
  assert.equal(same({ issuerId: "a", keyVersion: 1.5 }, { issuerId: "a", keyVersion: 1.5 }), false, "a non-integer key version is not a key id");
  assert.equal(same({ issuerId: "a", keyVersion: 2 ** 53 }, { issuerId: "a", keyVersion: 2 ** 53 }), false, "outside the safe-integer range is not a key id");
  assert.equal(same({ issuerId: "", keyVersion: 0 }, { issuerId: "", keyVersion: 0 }), false, "an empty issuer id is not a key id");
  assert.equal(same({ issuerId: "a", keyVersion: -1 }, { issuerId: "a", keyVersion: -1 }), false, "a negative key version is not a key id");
});
