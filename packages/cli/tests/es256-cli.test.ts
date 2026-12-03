// SPDX-License-Identifier: Apache-2.0
// ES256 / ESP256 through the shipped CLI (dist/cli.js): sign, inspect and verify end to end.
// Item #29. Throwaway P-256 keys are generated per run; no real key is read.
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import { test } from "node:test";

import { ed25519PublicKey, parseEnvelope, parseProtectedHeaders, serializeKeyId, verifyAttestation } from "@blackbox/core";
import { es256GenerateKeyPair } from "@blackbox/core/es256-node";

const CLI = join(dirname(fileURLToPath(import.meta.url)), "..", "dist", "cli.js");
const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
function cli(args: ReadonlyArray<string>): { code: number; stdout: string; stderr: string } {
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", timeout: 30_000 });
  return { code: r.status ?? -1, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}
const done = (dir: string): void => { try { rmSync(dir, { recursive: true, force: true }); } catch { /* tolerated */ } };
const KID = serializeKeyId({ issuerId: "es-cli", keyVersion: 0 });

function setup(): { dir: string; kp: ReturnType<typeof es256GenerateKeyPair>; keyFile: string; payload: string; base: string[]; bundleFor: (pubHex: string) => string } {
  const dir = mkdtempSync(join(tmpdir(), "bb-es256-cli-"));
  const kp = es256GenerateKeyPair();
  const keyFile = join(dir, "p256-secret.hex");
  const payload = join(dir, "payload.bin");
  writeFileSync(keyFile, hex(kp.privateScalar));
  writeFileSync(payload, Buffer.from([1, 2, 3, 4]));
  const base = ["sign", "--payload", payload, "--key", keyFile, "--issuer", "es-cli", "--counter", "5", "--bundle-version", "0", "--key-version", "0",
    "--nonce", "0708090a0b0c0d0e0f10111213141516", "--timestamp", "2026-06-01T00:00:00Z", "--stream-id", "s"];
  const bundleFor = (pubHex: string): string => {
    const p = join(dir, `bundle-${pubHex.slice(0, 6)}-${String(pubHex.length)}.json`);
    writeFileSync(p, JSON.stringify({ bundleVersion: 0, authorizedIssuers: [{ issuerId: "es-cli", keyVersion: 0 }], publicKeysByKeyId: { [KID]: pubHex }, revokedKeyIds: [] }));
    return p;
  };
  return { dir, kp, keyFile, payload, base, bundleFor };
}

test("ES256 CLI: sign --alg ES256 and ESP256, inspect shows the alg, verify passes with a 65-byte bundle key", () => {
  const { dir, kp, base, bundleFor } = setup();
  try {
    const bundle = bundleFor(hex(kp.publicKey));
    for (const [alg, num] of [["ES256", "-7"], ["ESP256", "-9"]] as const) {
      const out = join(dir, `${alg}.cose`);
      const s = cli([...base, "--alg", alg, "--output", out]);
      assert.equal(s.code, 0, s.stderr);
      const ins = cli(["inspect", out]);
      assert.equal(ins.code, 0, ins.stderr);
      assert.match(ins.stdout, new RegExp(`alg:\\s+${num} \\(${alg};`));
      const v = cli(["verify", out, "--bundle", bundle, "--signer-key-id", "es-cli:0", "--json"]);
      assert.equal(v.code, 0, v.stdout + v.stderr);
      const j = JSON.parse(v.stdout) as { composite: boolean; axes: Record<string, unknown> };
      assert.equal(j.composite, true);
      assert.equal(j.axes["cryptographic"], true);
      assert.equal(j.axes["semantic"], true);
      // the same bytes verify through the library, and the header carries the chosen alg
      const bytes = new Uint8Array(readFileSync(out));
      assert.equal(parseProtectedHeaders(parseEnvelope(bytes).protectedHeaders).alg, Number(num));
      const lib = verifyAttestation(bytes, { issuerId: "es-cli", keyVersion: 0 }, {
        bundleVersion: 0, authorizedIssuers: [{ issuerId: "es-cli", keyVersion: 0 }],
        publicKeysByKeyId: new Map([[KID, kp.publicKey]]), revokedKeyIds: new Set<string>(),
      });
      assert.equal(lib.composite, true);
    }
  } finally { done(dir); }
});

test("ES256 CLI negatives: tamper, wrong key, Ed25519 key for an ES256 receipt, off-curve and wrong-length bundle keys", () => {
  const { dir, kp, base, bundleFor } = setup();
  try {
    const out = join(dir, "r.cose");
    assert.equal(cli([...base, "--alg", "ES256", "--output", out]).code, 0);
    const good = bundleFor(hex(kp.publicKey));
    assert.equal(cli(["verify", out, "--bundle", good, "--signer-key-id", "es-cli:0"]).code, 0);
    // tampered payload byte
    const t = Uint8Array.from(readFileSync(out));
    const at = t.length - 64 - 2 - 1;
    assert.equal(t[at], 4);
    t[at] = 5;
    const tp = join(dir, "t.cose"); writeFileSync(tp, t);
    const tv = cli(["verify", tp, "--bundle", good, "--signer-key-id", "es-cli:0"]);
    assert.notEqual(tv.code, 0);
    assert.match(tv.stdout, /SIGNATURE_INVALID/);
    // another P-256 key
    const other = es256GenerateKeyPair();
    const wv = cli(["verify", out, "--bundle", bundleFor(hex(other.publicKey)), "--signer-key-id", "es-cli:0"]);
    assert.notEqual(wv.code, 0);
    assert.match(wv.stdout, /ES256 verification failed/);
    // an Ed25519 key under the same id
    const ed = hex(ed25519PublicKey(new Uint8Array(32).map((_, i) => i + 1)));
    assert.notEqual(cli(["verify", out, "--bundle", bundleFor(ed), "--signer-key-id", "es-cli:0"]).code, 0);
    // off-curve 65-byte key is refused when the bundle is loaded
    const bad = Uint8Array.from(kp.publicKey); bad[64] = (bad[64] ?? 0) ^ 1;
    const bv = cli(["verify", out, "--bundle", bundleFor(hex(bad)), "--signer-key-id", "es-cli:0"]);
    assert.notEqual(bv.code, 0);
    assert.match(bv.stderr, /not a valid uncompressed P-256 point/);
    // a 33-byte compressed point is refused
    const comp = new Uint8Array(33); comp[0] = 2; comp.set(kp.publicKey.subarray(1, 33), 1);
    const cv = cli(["verify", out, "--bundle", bundleFor(hex(comp)), "--signer-key-id", "es-cli:0"]);
    assert.notEqual(cv.code, 0);
    assert.match(cv.stderr, /32 bytes \(Ed25519\) or 65 bytes/);
  } finally { done(dir); }
});

test("ES256 CLI sign refusals write no file: unknown alg, short key, zero scalar, and the tagged form is refused by the default verify profile", () => {
  const { dir, kp, base, bundleFor } = setup();
  try {
    const out = join(dir, "x.cose");
    const a = cli([...base, "--alg", "RS256", "--output", out]);
    assert.notEqual(a.code, 0); assert.match(a.stderr, /--alg must be EdDSA, ES256 or ESP256/); assert.equal(existsSync(out), false);
    const shortKey = join(dir, "short.hex"); writeFileSync(shortKey, "ab".repeat(31));
    const s = cli([...base.map((x) => (x === base[base.indexOf("--key") + 1] ? shortKey : x)), "--alg", "ES256", "--output", out]);
    assert.notEqual(s.code, 0); assert.equal(existsSync(out), false);
    const zeroKey = join(dir, "zero.hex"); writeFileSync(zeroKey, "00".repeat(32));
    const z = cli([...base.map((x) => (x === base[base.indexOf("--key") + 1] ? zeroKey : x)), "--alg", "ES256", "--output", out]);
    assert.notEqual(z.code, 0); assert.equal(existsSync(out), false);
    const tagged = join(dir, "tagged.cose");
    assert.equal(cli([...base, "--alg", "ES256", "--tagged", "--output", tagged]).code, 0);
    assert.equal(readFileSync(tagged)[0], 0xd2);
    assert.notEqual(cli(["verify", tagged, "--bundle", bundleFor(hex(kp.publicKey)), "--signer-key-id", "es-cli:0"]).code, 0);
  } finally { done(dir); }
});
