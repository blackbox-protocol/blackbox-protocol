// SPDX-License-Identifier: Apache-2.0
// Direct tests added for ULTRA-1 Phase 2 (items 1 and 29). Each one targets a behaviour that a planted change could alter without any earlier
// test failing. The CLI is run as the built dist/cli.js, like the other CLI tests.
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import { test } from "node:test";

import { ed25519PublicKey, serializeKeyId } from "@blackbox/core";

import { readBoundedFile, validateMaxBytes } from "../src/util/bounded-read.ts";

const CLI = join(dirname(fileURLToPath(import.meta.url)), "..", "dist", "cli.js");
const hex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
function cli(args: ReadonlyArray<string>): { code: number; stdout: string; stderr: string } {
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", timeout: 30_000 });
  return { code: r.status ?? -1, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}

function signed(issuer: string, extra: string[] = []): { dir: string; env: string; bundle: string } {
  const dir = mkdtempSync(join(tmpdir(), "bb-ultra1-cli-"));
  const sk = new Uint8Array(32).map((_, i) => i + 7);
  writeFileSync(join(dir, "secret.hex"), hex(sk));
  writeFileSync(join(dir, "payload.bin"), Buffer.from([9, 8, 7]));
  const env = join(dir, "env.cose");
  const s = cli(["sign", "--payload", join(dir, "payload.bin"), "--key", join(dir, "secret.hex"), "--issuer", issuer, "--counter", "1",
    "--bundle-version", "0", "--key-version", "0", "--nonce", "00112233445566778899aabbccddeeff", "--timestamp", "2026-06-04T00:00:00Z",
    "--output", env, ...extra]);
  assert.equal(s.code, 0, s.stderr);
  const kid = serializeKeyId({ issuerId: issuer, keyVersion: 0 });
  const bundle = join(dir, "bundle.json");
  writeFileSync(bundle, JSON.stringify({ bundleVersion: 0, authorizedIssuers: [{ issuerId: issuer, keyVersion: 0 }], publicKeysByKeyId: { [kid]: hex(ed25519PublicKey(sk)) }, revokedKeyIds: [] }));
  return { dir, env, bundle };
}

test("U-CLI-1 a file of exactly the cap reads, one byte over is refused, and a cap of zero is refused", () => {
  const dir = mkdtempSync(join(tmpdir(), "bb-ultra1-cap-"));
  try {
    const f = join(dir, "ten.bin");
    writeFileSync(f, Buffer.alloc(10, 1));
    assert.equal(readBoundedFile(f, { maxBytes: 10 }).length, 10);
    assert.equal(readBoundedFile(f, { maxBytes: 11 }).length, 10);
    assert.throws(() => readBoundedFile(f, { maxBytes: 9 }), /exceeds maximum size/);
    assert.throws(() => validateMaxBytes(0), /positive integer/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("U-CLI-2 verify --stream-id: the receipt's own stream id passes, another one is refused with a mismatch message and exit code 1", () => {
  const { dir, env, bundle } = signed("ultra1-s", ["--stream-id", "stream-a"]);
  try {
    const ok = cli(["verify", env, "--bundle", bundle, "--signer-key-id", "ultra1-s:0", "--stream-id", "stream-a"]);
    assert.equal(ok.code, 0, ok.stdout + ok.stderr);
    assert.match(ok.stdout, /composite: PASS/);
    const bad = cli(["verify", env, "--bundle", bundle, "--signer-key-id", "ultra1-s:0", "--stream-id", "stream-b"]);
    assert.equal(bad.code, 1);
    assert.match(bad.stderr, /--stream-id mismatch/);
    assert.doesNotMatch(bad.stdout, /composite: PASS/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("U-CLI-3 verify --signer-key-id splits at the LAST colon: an issuer id that itself contains a colon verifies", () => {
  const { dir, env, bundle } = signed("org:unit", ["--stream-id", "ultra1-colon-sequence"]); // S8-28 step 4: stream ID required
  try {
    const ok = cli(["verify", env, "--bundle", bundle, "--signer-key-id", "org:unit:0"]);
    assert.equal(ok.code, 0, ok.stdout + ok.stderr);
    assert.match(ok.stdout, /composite: PASS/);
    const wrong = cli(["verify", env, "--bundle", bundle, "--signer-key-id", "org:0"]);
    assert.notEqual(wrong.code, 0);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
