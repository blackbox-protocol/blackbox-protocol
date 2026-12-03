// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol.
// ORDER GROUP 1 Stage 2 (#5, wording only): `blackbox verify` says in plain words that verifying is not authorizing and that only
// the gate allows an action. No behaviour change: the exit code and the --json output's keys are pinned unchanged here.
// Runs the built dist/cli.js as a child process, like cli-smoke.test.ts. Synthetic key only.
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import { test } from "node:test";

import { ed25519PublicKey, serializeKeyId } from "@blackbox/core";
// S8-28 step 5: the internal legacy entry (stream ID optional); listed in packages/core/LEGACY-ISSUANCE-CALLERS.md
import { issueAttestation } from "../../core/src/index.ts";

const CLI = join(dirname(fileURLToPath(import.meta.url)), "..", "dist", "cli.js");
const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const run = (args: string[]): { code: number; out: string } => {
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", timeout: 30_000 });
  return { code: r.status ?? -1, out: r.stdout ?? "" };
};

const dir = mkdtempSync(join(tmpdir(), "c7-verify-wording-"));
const sk = new Uint8Array(32).map((_, i) => (i * 3 + 11) & 0xff);
const pk = ed25519PublicKey(sk);
const receiptPath = join(dir, "r.cose");
writeFileSync(receiptPath, issueAttestation({ issuerId: "c7-w", keyVersion: 0, secretKey: sk, publicKey: pk, nonce: new Uint8Array(16).fill(7),
  counter: 1n, timestamp: "2026-11-25T00:00:00Z", bundleVersion: 0, payload: new Uint8Array([1, 2, 3]), streamId: "c7-w" }));
const bundlePath = join(dir, "bundle.json");
writeFileSync(bundlePath, JSON.stringify({ bundleVersion: 0, authorizedIssuers: [{ issuerId: "c7-w", keyVersion: 0 }],
  publicKeysByKeyId: { [serializeKeyId({ issuerId: "c7-w", keyVersion: 0 })]: hex(pk) }, revokedKeyIds: [] }));
const NOTE = /verifying is not authorizing\. Only the Blackbox gate allows an action\./i;

test("C7-W CLI: the human verify output says verifying is not authorizing and only the gate allows; a PASS still exits 0", () => {
  const r = run(["verify", receiptPath, "--bundle", bundlePath, "--signer-key-id", "c7-w:0"]);
  assert.equal(r.code, 0);
  assert.match(r.out, /composite: PASS/);
  assert.match(r.out, NOTE);
});

test("C7-W CLI control: the --json output keeps exactly its keys (composite, axes, perAxisErrors) and carries no wording", () => {
  const r = run(["verify", receiptPath, "--bundle", bundlePath, "--signer-key-id", "c7-w:0", "--json"]);
  assert.equal(r.code, 0);
  assert.deepEqual(Object.keys(JSON.parse(r.out) as object).sort(), ["axes", "composite", "perAxisErrors"]);
  assert.doesNotMatch(r.out, NOTE);
});
