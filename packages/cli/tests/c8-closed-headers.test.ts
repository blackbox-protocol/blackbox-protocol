// SPDX-License-Identifier: Apache-2.0
// C8 step 1: the shipped CLI bundle (dist/cli.js) applies core's closed protected-header schema: a correctly signed
// receipt with a label outside SCHEMA.cddl fails verification; the schema-exact control passes.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { buildCoseSign1, buildSigStructure, cborEncodeDeterministic, ed25519PublicKey, ed25519Sign, EDDSA_ALG } from "@blackbox/core";
import type { CborKey, CborValue } from "@blackbox/core";

const CLI = join(dirname(fileURLToPath(import.meta.url)), "..", "dist", "cli.js");
const SK = new Uint8Array(32).map((_, i) => (i * 5 + 9) & 0xff);
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

function receipt(extra?: [CborKey, CborValue]): Uint8Array {
  const m = new Map<CborKey, CborValue>([[1, EDDSA_ALG], ["issuer_id", "c8-cli"], ["key_version", 0], ["nonce", new Uint8Array(16).fill(3)],
    ["counter", 0n], ["timestamp", "2026-11-15T00:00:00Z"], ["bundle_version", 1]]);
  if (extra) m.set(extra[0], extra[1]);
  const prot = cborEncodeDeterministic(m);
  const payload = new Uint8Array([9, 9, 9]);
  return buildCoseSign1(prot, payload, ed25519Sign(buildSigStructure(prot, payload), SK));
}

function verify(bytes: Uint8Array): { status: number | null; semantic: unknown } {
  const d = mkdtempSync(join(tmpdir(), "c8-cli-"));
  writeFileSync(join(d, "r.cbor"), bytes);
  writeFileSync(join(d, "bundle.json"), JSON.stringify({ bundleVersion: 1, authorizedIssuers: [{ issuerId: "c8-cli", keyVersion: 0 }],
    publicKeysByKeyId: { "c8-cli:0": hex(ed25519PublicKey(SK)) }, revokedKeyIds: [] }));
  const r = spawnSync(process.execPath, [CLI, "verify", join(d, "r.cbor"), "--bundle", join(d, "bundle.json"), "--signer-key-id", "c8-cli:0", "--json"], { encoding: "utf8" });
  let semantic: unknown = null;
  try {
    semantic = (JSON.parse(r.stdout) as { axes?: { semantic?: unknown } }).axes?.semantic ?? null;
  } catch {
    semantic = null;
  }
  return { status: r.status, semantic };
}

test("C8 CLI control: a schema-exact receipt verifies", () => {
  const r = verify(receipt());
  assert.equal(r.status, 0);
  assert.equal(r.semantic, true);
});

test("C8 CLI: a correctly signed receipt with an unknown protected label fails the semantic axis and exits non-zero", () => {
  const r = verify(receipt([99, 1]));
  assert.notEqual(r.status, 0);
  assert.equal(r.semantic, false);
});
