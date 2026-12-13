// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol.
// Chair final order section 16a (registered in items/launch/c16/16A-REGISTRATION.md before the output change): `blackbox verify` says
// explicitly REPLAY NOT EVALUATED whenever the replay axis was not evaluated, so a valid receipt is never presented as an
// unconditional authorization. Compatibility (pinned elsewhere and re-checked here): the exit code and the --json keys are unchanged.
// Runs the built dist/cli.js as a child process. Synthetic key only.
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import { test } from "node:test";

import { ed25519PublicKey, issueAttestation, serializeKeyId } from "@blackbox/core";

const CLI = join(dirname(fileURLToPath(import.meta.url)), "..", "dist", "cli.js");
const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const run = (args: string[]): { code: number; out: string } => {
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", timeout: 30_000 });
  return { code: r.status ?? -1, out: r.stdout ?? "" };
};
const dir = mkdtempSync(join(tmpdir(), "c16a-rne-"));
const sk = new Uint8Array(32).map((_, i) => (i * 5 + 13) & 0xff);
const pk = ed25519PublicKey(sk);
const receiptPath = join(dir, "r.cose");
writeFileSync(receiptPath, issueAttestation({ issuerId: "c16a", keyVersion: 0, secretKey: sk, publicKey: pk, nonce: new Uint8Array(16).fill(9),
  counter: 1n, timestamp: "2026-11-30T00:00:00Z", bundleVersion: 0, payload: new Uint8Array([1]), streamId: "c16a" }));
const bundlePath = join(dir, "bundle.json");
writeFileSync(bundlePath, JSON.stringify({ bundleVersion: 0, authorizedIssuers: [{ issuerId: "c16a", keyVersion: 0 }],
  publicKeysByKeyId: { [serializeKeyId({ issuerId: "c16a", keyVersion: 0 })]: hex(pk) }, revokedKeyIds: [] }));
const BASE = ["verify", receiptPath, "--bundle", bundlePath, "--signer-key-id", "c16a:0"];
const RNE = /REPLAY NOT EVALUATED/;

test("16A-CLI-1 a valid receipt verified without replay state: the output says REPLAY NOT EVALUATED and that it is not an authorization; exit 0 unchanged", () => {
  const r = run(BASE);
  assert.equal(r.code, 0);
  assert.match(r.out, /composite: PASS/);
  assert.match(r.out, RNE);
  assert.match(r.out, /not (an )?authoriz/i);
});

test("16A-CLI-2 with --replay-state (strict) the replay axis IS evaluated: no REPLAY NOT EVALUATED line", () => {
  const r = run([...BASE, "--replay-state", join(dir, "state.json")]);
  assert.equal(r.code, 0, r.out);
  assert.doesNotMatch(r.out, RNE);
});

test("16A-CLI-3 compatibility: --json keeps exactly its keys, and its replay axis says not_evaluated explicitly", () => {
  const r = run([...BASE, "--json"]);
  assert.equal(r.code, 0);
  const j = JSON.parse(r.out) as { axes: { replay: unknown } };
  assert.deepEqual(Object.keys(j).sort(), ["axes", "composite", "perAxisErrors"]);
  assert.equal(j.axes.replay, "not_evaluated");
});

// VERIFY-NOT-EVALUATED-1 (Owner ruling 10 Dec 2026, item 3): reporting only. The verdict line itself names the axes that were not
// evaluated; the exit code and the --json output are unchanged.
const VERDICT_LINE = (out: string): string => out.split(/\r?\n/).find((l) => l.startsWith("composite: ")) ?? "";
test("NE-CLI-1 without replay state the verdict line reads 'composite: PASS (not evaluated: replay, chain)'; exit 0 unchanged", () => {
  const r = run(BASE);
  assert.equal(r.code, 0);
  assert.equal(VERDICT_LINE(r.out), "composite: PASS (not evaluated: replay, chain)");
});

test("NE-CLI-2 negative control: with --replay-state (strict) replay is evaluated and is NOT named; chain still is", () => {
  const r = run([...BASE, "--replay-state", join(dir, "state-ne2.json")]);
  assert.equal(r.code, 0, r.out);
  assert.equal(VERDICT_LINE(r.out), "composite: PASS (not evaluated: chain)");
});

test("NE-CLI-3 negative control: a tampered receipt still prints composite: FAIL with exit 1 (the annotation never changes a verdict)", () => {
  const bad = join(dir, "r-bad.cose");
  const b = Buffer.from(issueAttestation({ issuerId: "c16a", keyVersion: 0, secretKey: sk, publicKey: pk, nonce: new Uint8Array(16).fill(9),
    counter: 1n, timestamp: "2026-11-30T00:00:00Z", bundleVersion: 0, payload: new Uint8Array([1]), streamId: "c16a" }));
  b[b.length - 1] = (b[b.length - 1] as number) ^ 0x01; writeFileSync(bad, b);
  const r = run(["verify", bad, "--bundle", bundlePath, "--signer-key-id", "c16a:0"]);
  assert.equal(r.code, 1);
  assert.match(VERDICT_LINE(r.out), /^composite: FAIL( \(not evaluated: [a-z, ]+\))?$/);
});