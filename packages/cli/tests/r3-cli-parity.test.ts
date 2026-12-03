// SPDX-License-Identifier: Apache-2.0
// R3 parity tests for the CLI path (design.md 3.1): `verify --replay-state` goes through verifyAttestation with the file tracker,
// so authorization/revocation are decided BEFORE replay state is consumed, and a bundle file WITHOUT revokedKeyIds is missing
// revocation evidence (fails closed; an explicit [] is valid evidence). Runs the built dist/cli.js like cli-smoke.test.ts.
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import { test } from "node:test";

import { ed25519PublicKey, serializeKeyId } from "@blackbox/core";

const CLI = join(dirname(fileURLToPath(import.meta.url)), "..", "dist", "cli.js");
const hex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
function cli(args: ReadonlyArray<string>): { code: number; stdout: string; stderr: string } {
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", timeout: 30_000 });
  return { code: r.status ?? -1, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}

function setup(): { dir: string; env: string; pk: Uint8Array } {
  const dir = mkdtempSync(join(tmpdir(), "bb-r3-cli-"));
  const sk = new Uint8Array(32).map((_, i) => i + 1);
  writeFileSync(join(dir, "secret.hex"), hex(sk));
  writeFileSync(join(dir, "payload.bin"), Buffer.from([1, 2, 3]));
  const env = join(dir, "env.cose");
  const s = cli(["sign", "--payload", join(dir, "payload.bin"), "--key", join(dir, "secret.hex"), "--issuer", "r3", "--counter", "1",
    "--bundle-version", "0", "--key-version", "0", "--nonce", "00112233445566778899aabbccddeeff", "--timestamp", "2026-06-04T00:00:00Z",
    "--stream-id", "s1", "--output", env]);
  assert.equal(s.code, 0, s.stderr);
  return { dir, env, pk: ed25519PublicKey(sk) };
}
function writeBundle(dir: string, name: string, b: Record<string, unknown>): string {
  const p = join(dir, name); writeFileSync(p, JSON.stringify(b)); return p;
}
const verify = (env: string, bundle: string, state: string, extra: string[] = []) =>
  cli(["verify", env, "--bundle", bundle, "--signer-key-id", "r3:0", "--replay-state", state, "--replay-mode", "strict", "--json", ...extra]);
const parse = (s: string) => JSON.parse(s) as { composite: boolean; axes: Record<string, unknown>; perAxisErrors: Array<{ code: string }> };

test("D2 CLI parity: key in publicKeysByKeyId but issuer NOT authorized => authorization false, replay not_evaluated, replay state NOT created", () => {
  const { dir, env, pk } = setup();
  try {
    const kid = serializeKeyId({ issuerId: "r3", keyVersion: 0 });
    const b = writeBundle(dir, "unauth.json", { bundleVersion: 0, authorizedIssuers: [], publicKeysByKeyId: { [kid]: hex(pk) }, revokedKeyIds: [] });
    const state = join(dir, "replay.state");
    const r = verify(env, b, state);
    assert.equal(r.code, 1, `exit code; ${r.stderr}`);
    const j = parse(r.stdout);
    assert.equal(j.axes["authorization"], false); assert.equal(j.axes["replay"], "not_evaluated"); assert.equal(j.composite, false);
    assert.equal(existsSync(state), false, "an unauthorized receipt must not create or consume replay state");
    // the nonce is still free: the same receipt under an authorizing bundle passes and then replays
    const good = writeBundle(dir, "good.json", { bundleVersion: 0, authorizedIssuers: [{ issuerId: "r3", keyVersion: 0 }], publicKeysByKeyId: { [kid]: hex(pk) }, revokedKeyIds: [] });
    const ok = parse(verify(env, good, state).stdout);
    assert.equal(ok.composite, true); assert.equal(ok.axes["replay"], true);
    assert.equal(parse(verify(env, good, state).stdout).axes["replay"], false, "second use is a replay");
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("D2 CLI: a bundle file WITHOUT revokedKeyIds is missing revocation evidence => revocation false, REVOCATION_EVIDENCE_MISSING, replay not consumed", () => {
  const { dir, env, pk } = setup();
  try {
    const kid = serializeKeyId({ issuerId: "r3", keyVersion: 0 });
    const b = writeBundle(dir, "norev.json", { bundleVersion: 0, authorizedIssuers: [{ issuerId: "r3", keyVersion: 0 }], publicKeysByKeyId: { [kid]: hex(pk) } });
    const state = join(dir, "replay.state");
    const r = verify(env, b, state);
    assert.equal(r.code, 1);
    const j = parse(r.stdout);
    assert.equal(j.axes["revocation"], false); assert.equal(j.axes["replay"], "not_evaluated");
    assert.ok(j.perAxisErrors.some((e) => e.code === "REVOCATION_EVIDENCE_MISSING"));
    assert.equal(existsSync(state), false);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
