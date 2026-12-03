// SPDX-License-Identifier: Apache-2.0
// GREEN-10 Item 5b: a caller's REQUIRED authority level is enforced, not merely displayed. requireAuthorityBasis(session, required)
// returns the session's basis when it meets the requirement and otherwise THROWS (AuthorityBasisError, code
// AUTHORITY_BASIS_INSUFFICIENT): a caller requiring REGISTRY_BACKED gets a hard failure on a REQUEST_ONLY or REGISTRY_UNCONFIRMED
// session, never a result with a weaker label to overlook. A session that is not FINALIZED meets no requirement. An unknown
// required value is refused (fail closed). LIMIT: passing against a caller-supplied request bundle or an unauthenticated registry is
// NOT authenticated revocation (AWAITING-U2). Written before the function existed (logs\i5-baseline.txt). Synthetic keys only.
import { test } from "node:test";
import assert from "node:assert/strict";
import { ed25519PublicKey, serializeKeyId } from "../src/index.ts";
import type { TrustAnchorBundle } from "../src/index.ts";
import * as internal from "../src/internal.ts";
import { buildTrustAnchorRegistry, runExternalVerificationContract } from "../src/internal.ts";
import type { IssuerAuthorityNode, VerificationSession } from "../src/internal.ts";
// S8-28 step 5: the internal legacy entry (stream ID optional); listed in packages/core/LEGACY-ISSUANCE-CALLERS.md
import { issueAttestation } from "../src/index.ts";

const fn = (internal as unknown as Record<string, unknown>)["requireAuthorityBasis"] as ((s: VerificationSession, r: string) => string) | undefined;
const req = (s: VerificationSession, r: string): string => { assert.equal(typeof fn, "function", "requireAuthorityBasis is not exported from internal.ts"); return fn!(s, r); };
const sk = new Uint8Array(32).map((_, i) => (i * 7 + 3) & 0xff); const pk = ed25519PublicKey(sk);
const ROOTSK = new Uint8Array(32).map((_, i) => (i * 7 + 4) & 0xff);
const id = { issuerId: "g10-req", keyVersion: 0 }; const root = { issuerId: "g10-req-root", keyVersion: 0 };
const b: TrustAnchorBundle = { bundleVersion: 1, authorizedIssuers: [id], publicKeysByKeyId: new Map([[serializeKeyId(id), pk], [serializeKeyId(root), ed25519PublicKey(ROOTSK)]]), revokedKeyIds: new Set() };
const node = (k: typeof id, status: "ACTIVE" | "REVOKED" = "ACTIVE"): IssuerAuthorityNode => ({ ...k, publicKeyHex: "00".repeat(32), bundleVersion: 1, status });
const reg = (extra: IssuerAuthorityNode[] = []) => buildTrustAnchorRegistry([{ bundle: b, nodes: [node(root), node(id), ...extra],
  edges: [{ parentIssuerId: root.issuerId, parentKeyVersion: 0, childIssuerId: id.issuerId, childKeyVersion: 0, bundleVersion: 1 }], rootIssuerId: root.issuerId, rootKeyVersion: 0 }]);
const r = issueAttestation({ ...id, secretKey: sk, publicKey: pk, nonce: new Uint8Array(16).fill(1), counter: 1n, timestamp: "2026-06-01T00:00:00Z", bundleVersion: 1, payload: new Uint8Array([1]), streamId: "g10-req" });
const session = (registry?: ReturnType<typeof reg>, bundle: TrustAnchorBundle = b) => runExternalVerificationContract({ requestVersion: 1, attestationBytes: r, signerKeyId: id,
  trustAnchorBundle: bundle, trustAnchorVersion: "t", issuerId: id.issuerId, keyVersion: 0, ...(registry === undefined ? {} : { registry }) }).session;
const refused = (f: () => unknown, what: string): void => {
  assert.throws(f, (e: unknown) => (e as { name?: string }).name === "AuthorityBasisError" && (e as { code?: string }).code === "AUTHORITY_BASIS_INSUFFICIENT", what);
};

test("REQUEST_ONLY session: meets REQUEST_ONLY; a REGISTRY_BACKED requirement is a hard failure", () => {
  const s = session();
  assert.equal(req(s, "REQUEST_ONLY"), "REQUEST_ONLY");
  refused(() => req(s, "REGISTRY_BACKED"), "REQUEST_ONLY must not satisfy REGISTRY_BACKED");
  refused(() => req(s, "REGISTRY_UNCONFIRMED"), "REQUEST_ONLY must not satisfy REGISTRY_UNCONFIRMED");
});

test("REGISTRY_UNCONFIRMED session (an unrelated defect elsewhere): a REGISTRY_BACKED requirement is a hard failure", () => {
  const s = session(reg([{ issuerId: "g10-req-orphan", keyVersion: 0, publicKeyHex: "00".repeat(32), bundleVersion: 1, status: "ACTIVE" }]));
  assert.equal(s.state, "FINALIZED");
  assert.equal(req(s, "REGISTRY_UNCONFIRMED"), "REGISTRY_UNCONFIRMED");
  assert.equal(req(s, "REQUEST_ONLY"), "REGISTRY_UNCONFIRMED");
  refused(() => req(s, "REGISTRY_BACKED"), "REGISTRY_UNCONFIRMED must not satisfy REGISTRY_BACKED");
});

test("REGISTRY_BACKED session meets every requirement (positive control)", () => {
  const s = session(reg());
  for (const want of ["REQUEST_ONLY", "REGISTRY_UNCONFIRMED", "REGISTRY_BACKED"]) assert.equal(req(s, want), "REGISTRY_BACKED", want);
});

test("a session that is not FINALIZED meets no requirement; an unknown required value is refused", () => {
  const { revokedKeyIds: _d, ...noSet } = b; void _d;
  const failed = session(undefined, noSet as TrustAnchorBundle);
  assert.notEqual(failed.state, "FINALIZED");
  refused(() => req(failed, "REQUEST_ONLY"), "FAILED session");
  refused(() => req(session(reg()), "registry_backed"), "unknown required value (case variant)");
  refused(() => req(session(reg()), "ANY"), "unknown required value");
});
