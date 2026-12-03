// SPDX-License-Identifier: Apache-2.0
// A1 TEST (NEW, NOT part of the frozen R3 test source). The frozen R3 CLI test for the missing-revocation-evidence
// loader behaviour needs the B.7 CLI flags (--replay-state), so D2b is proven here at the loader level instead:
// an ABSENT or null revokedKeyIds is MISSING revocation evidence (passed on as undefined, so verification fails closed),
// an explicit [] is valid evidence ("nothing revoked"), a listed id is kept, a non-array is refused.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { loadTrustAnchorBundle } from "../src/util/bundle.ts";

const KEY_HEX = "ab".repeat(32);
function load(extra: Record<string, unknown>): ReturnType<typeof loadTrustAnchorBundle> {
  const dir = mkdtempSync(join(tmpdir(), "bb-a1-bundle-"));
  try {
    const p = join(dir, "bundle.json");
    writeFileSync(p, JSON.stringify({ bundleVersion: 0, authorizedIssuers: [{ issuerId: "iss", keyVersion: 0 }], publicKeysByKeyId: { "iss:0": KEY_HEX }, ...extra }));
    return loadTrustAnchorBundle(p);
  } finally { try { rmSync(dir, { recursive: true, force: true }); } catch { /* tolerated */ } }
}

test("A1 bundle loader: absent revokedKeyIds is missing evidence (undefined, not an empty set)", () => {
  const b = load({});
  assert.equal(b.revokedKeyIds, undefined);
  assert.equal("revokedKeyIds" in b, false);
});
test("A1 bundle loader: null revokedKeyIds is missing evidence", () => {
  assert.equal(load({ revokedKeyIds: null }).revokedKeyIds, undefined);
});
test("A1 bundle loader: explicit empty revokedKeyIds is valid evidence (empty set)", () => {
  const b = load({ revokedKeyIds: [] });
  assert.ok(b.revokedKeyIds instanceof Set);
  assert.equal(b.revokedKeyIds.size, 0);
});
test("A1 bundle loader: a listed revoked id is kept", () => {
  const b = load({ revokedKeyIds: ["other:1"] });
  assert.ok(b.revokedKeyIds !== undefined && b.revokedKeyIds.has("other:1"));
});
test("A1 bundle loader: a non-array revokedKeyIds is refused", () => {
  assert.throws(() => load({ revokedKeyIds: "iss:0" }), /revokedKeyIds must be an array/);
});
