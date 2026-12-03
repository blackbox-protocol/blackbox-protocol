// SPDX-License-Identifier: Apache-2.0
// GREEN-9 Item 2 (G7-C): the public resolveReplayAuthority lookup returns the EFFECTIVE authority decided through
// registryRevocationState; it never hands a caller status "ACTIVE" for a key its own registry revokes or cannot vouch for.
// resolveAuthority stays the RAW record lookup (tested as raw here). Written before the change; baseline in logs\i2-baseline.txt.
// Synthetic keys only.
import { test } from "node:test";
import assert from "node:assert/strict";

import { serializeKeyId } from "../src/index.ts";
import { adjudicateReplayAttempt, resolveReplayAuthority } from "../src/replay-adjudication.ts"; // not public (API manifest REMOVE)
import type { KeyId, TrustAnchorBundle } from "../src/index.ts";
import { buildTrustAnchorRegistry, resolveAuthority } from "../src/internal.ts";
import type { IssuerAuthorityNode } from "../src/internal.ts";

const GOOD: KeyId = { issuerId: "k-good", keyVersion: 0 };
const ROOT: KeyId = { issuerId: "k-root", keyVersion: 0 };
const bundle = (revoked: Set<string> | undefined): TrustAnchorBundle => ({
  bundleVersion: 1, authorizedIssuers: [GOOD, ROOT], ...(revoked === undefined ? {} : { revokedKeyIds: revoked }),
});
const node = (k: KeyId, status: "ACTIVE" | "REVOKED" = "ACTIVE", publicKeyHex = "00".repeat(32)): IssuerAuthorityNode =>
  ({ issuerId: k.issuerId, keyVersion: k.keyVersion, publicKeyHex, bundleVersion: 1, status });
const registry = (b: TrustAnchorBundle, nodes: IssuerAuthorityNode[]) => buildTrustAnchorRegistry([{
  bundle: b, nodes, rootIssuerId: "k-root", rootKeyVersion: 0,
  edges: [{ parentIssuerId: "k-root", parentKeyVersion: 0, childIssuerId: "k-good", childKeyVersion: 0, bundleVersion: 1 }],
}]);
const adjudicate = (reg: ReturnType<typeof registry>) => adjudicateReplayAttempt({ attestationHash: "ab".repeat(32), signerKeyId: GOOD, nonceHex: "00".repeat(16), counter: 1n, registry: reg, bundleVersion: 1 });

test("G7-C ACTIVE node + key in the registry revocation set: resolveReplayAuthority is NOT ACTIVE (status REVOKED, a new object; the frozen record is unchanged)", () => {
  const reg = registry(bundle(new Set([serializeKeyId(GOOD)])), [node(ROOT), node(GOOD)]);
  const r = resolveReplayAuthority(reg, 1, GOOD);
  assert.notEqual(r?.status, "ACTIVE");
  assert.equal(r?.status, "REVOKED");
  assert.equal(resolveAuthority(reg, 1, GOOD)?.status, "ACTIVE", "the registry record itself is not mutated");
});

test("G7-C raw lookup documented as raw: resolveAuthority returns the recorded ACTIVE node although the set revokes the key", () => {
  const reg = registry(bundle(new Set([serializeKeyId(GOOD)])), [node(ROOT), node(GOOD)]);
  assert.equal(resolveAuthority(reg, 1, GOOD)?.status, "ACTIVE");
});

test("G7-C REVOKED node + key NOT in the set: REVOKED", () => {
  const reg = registry(bundle(new Set()), [node(ROOT), node(GOOD, "REVOKED")]);
  assert.equal(resolveReplayAuthority(reg, 1, GOOD)?.status, "REVOKED");
});

test("G7-C missing revocation set: undefined (the registry cannot vouch for the key)", () => {
  const reg = registry(bundle(undefined), [node(ROOT), node(GOOD)]);
  assert.equal(resolveReplayAuthority(reg, 1, GOOD), undefined);
});

test("G7-C malformed record: undefined", () => {
  const reg = registry(bundle(new Set()), [node(ROOT), { ...node(GOOD), status: "active" } as unknown as IssuerAuthorityNode]);
  assert.equal(resolveReplayAuthority(reg, 1, GOOD), undefined);
});

test("G7-C two conflicting records, both input orders: undefined and identical", () => {
  const a = registry(bundle(new Set()), [node(ROOT), node(GOOD, "ACTIVE"), node(GOOD, "REVOKED")]);
  const b = registry(bundle(new Set()), [node(ROOT), node(GOOD, "REVOKED"), node(GOOD, "ACTIVE")]);
  assert.equal(resolveReplayAuthority(a, 1, GOOD), undefined);
  assert.equal(resolveReplayAuthority(b, 1, GOOD), undefined);
  const c = registry(bundle(new Set()), [node(ROOT), node(GOOD, "ACTIVE", "00".repeat(32)), node(GOOD, "ACTIVE", "11".repeat(32))]);
  const d = registry(bundle(new Set()), [node(ROOT), node(GOOD, "ACTIVE", "11".repeat(32)), node(GOOD, "ACTIVE", "00".repeat(32))]);
  assert.equal(resolveReplayAuthority(c, 1, GOOD), undefined);
  assert.equal(resolveReplayAuthority(d, 1, GOOD), undefined);
});

test("G7-C identical duplicate records are one record: ACTIVE when the set is present and clean", () => {
  const reg = registry(bundle(new Set()), [node(ROOT), node(GOOD), node(GOOD)]);
  assert.equal(resolveReplayAuthority(reg, 1, GOOD)?.status, "ACTIVE");
});

test("G7-C adjudicateReplayAttempt verdicts unchanged: revoked by the set FAILED/AUTHORITY_REVOKED; missing set UNKNOWN; valid RESOLVED/ACTIVE", () => {
  const rev = adjudicate(registry(bundle(new Set([serializeKeyId(GOOD)])), [node(ROOT), node(GOOD)]));
  assert.equal(rev.verdict, "FAILED"); assert.equal(rev.authorityStatus, "REVOKED"); assert.ok(rev.failureCodes.includes("AUTHORITY_REVOKED"));
  const missing = adjudicate(registry(bundle(undefined), [node(ROOT), node(GOOD)]));
  assert.equal(missing.verdict, "FAILED"); assert.equal(missing.authorityStatus, "UNKNOWN");
  const ok = adjudicate(registry(bundle(new Set()), [node(ROOT), node(GOOD)]));
  assert.equal(ok.verdict, "RESOLVED"); assert.equal(ok.authorityStatus, "ACTIVE");
});
