// SPDX-License-Identifier: Apache-2.0
// A1 TEST (NEW, NOT part of the frozen R3 test source): B.7 `blackbox sign --tagged` and the new sign / verify flags.
// Runs the built dist/cli.js like cli-smoke.test.ts. The golden hex is the library output of the code before the change.
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import { test } from "node:test";

import { ed25519PublicKey, serializeKeyId, verifyAttestation } from "@blackbox/core";

const CLI = join(dirname(fileURLToPath(import.meta.url)), "..", "dist", "cli.js");
const GOLDEN_HEX =
  "845878a80127656e6f6e6365500708090a0b0c0d0e0f1011121314151667636f756e74657205696973737565725f69646261316973747265616d5f696461736974696d657374616d7074323032362d30362d30315430303a30303a30305a6b6b65795f76657273696f6e006e62756e646c655f76657273696f6e00a0430102035840716c3073c36a9b1ca8a2fbea49ce7d4ab12f86dc888a9aefbb87b2d8ae5fac2acf9ffffc26cda22cee79b772cd9c95b85ba2e889aad712df4b24b6318b7aee05";
const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
function cli(args: ReadonlyArray<string>): { code: number; stdout: string; stderr: string } {
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", timeout: 30_000 });
  return { code: r.status ?? -1, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}
function setup(): { dir: string; key: string; payload: string; base: string[] } {
  const dir = mkdtempSync(join(tmpdir(), "bb-a1-cli-"));
  const sk = new Uint8Array(32).map((_, i) => i + 1);
  const key = join(dir, "secret.hex"); const payload = join(dir, "payload.bin");
  writeFileSync(key, hex(sk)); writeFileSync(payload, Buffer.from([1, 2, 3]));
  const base = ["sign", "--payload", payload, "--key", key, "--issuer", "a1", "--counter", "5", "--bundle-version", "0", "--key-version", "0",
    "--nonce", "0708090a0b0c0d0e0f10111213141516", "--timestamp", "2026-06-01T00:00:00Z", "--stream-id", "s"];
  return { dir, key, payload, base };
}
const done = (dir: string): void => { try { rmSync(dir, { recursive: true, force: true }); } catch { /* tolerated */ } };

test("A1 CLI: sign without --tagged writes the legacy untagged receipt, byte for byte (golden)", () => {
  const { dir, base } = setup();
  try {
    const out = join(dir, "u.cose");
    const r = cli([...base, "--output", out]);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(hex(readFileSync(out)), GOLDEN_HEX);
  } finally { done(dir); }
});
test("A1 CLI: sign --tagged writes tag 18 (0xd2) + the identical array, and both forms verify with the library", () => {
  const { dir, base } = setup();
  try {
    const u = join(dir, "u.cose"); const t = join(dir, "t.cose");
    assert.equal(cli([...base, "--output", u]).code, 0);
    const r = cli([...base, "--tagged", "--output", t]);
    assert.equal(r.code, 0, r.stderr);
    const tb = readFileSync(t); const ub = readFileSync(u);
    assert.equal(tb[0], 0xd2);
    assert.equal(hex(tb.subarray(1)), hex(ub));
    const sk = new Uint8Array(32).map((_, i) => i + 1);
    const key = { issuerId: "a1", keyVersion: 0 };
    const bundle = { bundleVersion: 0, authorizedIssuers: [key], publicKeysByKeyId: new Map([[serializeKeyId(key), ed25519PublicKey(sk)]]), revokedKeyIds: new Set<string>() };
    assert.equal(verifyAttestation(new Uint8Array(tb), key, bundle, { coseTagPolicy: "tagged-only" }).composite, true);
    assert.equal(verifyAttestation(new Uint8Array(ub), key, bundle).composite, true);
    assert.equal(verifyAttestation(new Uint8Array(tb), key, bundle).composite, false, "default profile refuses tag 18 (existing behaviour preserved)");
  } finally { done(dir); }
});
test("A1 CLI: existing verify behaviour preserved: the untagged receipt verifies, the tagged one is refused by the default CLI profile", () => {
  const { dir, base } = setup();
  try {
    const sk = new Uint8Array(32).map((_, i) => i + 1);
    const kid = serializeKeyId({ issuerId: "a1", keyVersion: 0 });
    const b = join(dir, "bundle.json");
    writeFileSync(b, JSON.stringify({ bundleVersion: 0, authorizedIssuers: [{ issuerId: "a1", keyVersion: 0 }], publicKeysByKeyId: { [kid]: hex(ed25519PublicKey(sk)) }, revokedKeyIds: [] }));
    const u = join(dir, "u.cose"); const t = join(dir, "t.cose");
    assert.equal(cli([...base, "--output", u]).code, 0);
    assert.equal(cli([...base, "--tagged", "--output", t]).code, 0);
    assert.equal(cli(["verify", u, "--bundle", b, "--signer-key-id", "a1:0"]).code, 0);
    assert.notEqual(cli(["verify", t, "--bundle", b, "--signer-key-id", "a1:0"]).code, 0);
  } finally { done(dir); }
});
test("A1 CLI negative: a malformed --prev-hash is refused and no output file is written", () => {
  const { dir, base } = setup();
  try {
    for (const bad of ["zz", "abcd", "00".repeat(31), "00".repeat(33)]) {
      const out = join(dir, "bad.cose");
      const r = cli([...base, "--prev-hash", bad, "--output", out]);
      assert.notEqual(r.code, 0, `prev-hash ${bad.slice(0, 8)} must be refused`);
      assert.doesNotMatch(r.stderr, /unknown/i, "refused for the bad value, not for an unknown flag");
      assert.match(r.stderr, /hex|prev-hash|bytes/i);
      assert.equal(existsSync(out), false);
    }
  } finally { done(dir); }
});
test("A1 CLI negative: an unknown flag (also a mistyped --tag) is refused with exit 2 and no file is written; --prev-hash none / a 32-byte hash are accepted", () => {
  const { dir, base } = setup();
  try {
    const out = join(dir, "x.cose");
    const typo = cli([...base, "--tag", "--output", out]);
    assert.equal(typo.code, 2); assert.match(typo.stderr, /unknown flag: --tag/);
    assert.equal(existsSync(out), false);
    assert.equal(cli([...base, "--prev-hash", "none", "--output", join(dir, "g.cose")]).code, 0);
    assert.equal(cli([...base, "--prev-hash", "ab".repeat(32), "--receipt-kind", "k", "--output", join(dir, "c.cose")]).code, 0);
  } finally { done(dir); }
});
