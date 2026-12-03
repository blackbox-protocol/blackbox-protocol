// SPDX-License-Identifier: Apache-2.0
// PEM key import for the shipped CLI (dist/cli.js): private keys for sign and cosign, public keys in bundle JSON.
// Written before the implementation (item #29, step 2c). Throwaway keys generated per run; no real key is read.
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { generateKeyPairSync } from "node:crypto";
import assert from "node:assert/strict";
import { test } from "node:test";

import { ed25519PublicKey, issueMixedMultiSignerAttestation, parseCoseSign, parseSignerProtectedHeaders, serializeKeyId, verifyMultiSignerReceipt } from "@blackbox/core";
import type { KeyId, TrustAnchorBundle } from "@blackbox/core";
import { es256GenerateKeyPair } from "@blackbox/core/es256-node";

const CLI = join(dirname(fileURLToPath(import.meta.url)), "..", "dist", "cli.js");
const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
function cli(args: ReadonlyArray<string>): { code: number; stdout: string; stderr: string } {
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", timeout: 30_000 });
  return { code: r.status ?? -1, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}
const done = (dir: string): void => { try { rmSync(dir, { recursive: true, force: true }); } catch { /* tolerated */ } };
const KID = serializeKeyId({ issuerId: "pem-cli", keyVersion: 0 });

function edKeys() {
  const kp = generateKeyPairSync("ed25519");
  const seed = new Uint8Array(kp.privateKey.export({ format: "der", type: "pkcs8" }).subarray(-32));
  const pub = new Uint8Array(kp.publicKey.export({ format: "der", type: "spki" }).subarray(-32));
  return {
    seed, pub,
    privPem: kp.privateKey.export({ format: "pem", type: "pkcs8" }).toString(),
    pubPem: kp.publicKey.export({ format: "pem", type: "spki" }).toString(),
  };
}
function p256Keys() {
  const kp = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const jwk = kp.privateKey.export({ format: "jwk" });
  const pubPoint = new Uint8Array(65); pubPoint[0] = 4;
  pubPoint.set(Buffer.from(String(jwk.x), "base64url"), 1); pubPoint.set(Buffer.from(String(jwk.y), "base64url"), 33);
  return {
    scalar: new Uint8Array(Buffer.from(String(jwk.d), "base64url")), pubPoint,
    pkcs8: kp.privateKey.export({ format: "pem", type: "pkcs8" }).toString(),
    sec1: kp.privateKey.export({ format: "pem", type: "sec1" }).toString(),
    pubPem: kp.publicKey.export({ format: "pem", type: "spki" }).toString(),
  };
}
function setup() {
  const dir = mkdtempSync(join(tmpdir(), "bb-pem-cli-"));
  const payload = join(dir, "payload.bin");
  writeFileSync(payload, Buffer.from([1, 2, 3, 4]));
  const signBase = (keyFile: string): string[] => ["sign", "--payload", payload, "--key", keyFile, "--issuer", "pem-cli", "--counter", "5", "--bundle-version", "0",
    "--key-version", "0", "--nonce", "0708090a0b0c0d0e0f10111213141516", "--timestamp", "2026-06-01T00:00:00Z", "--stream-id", "s"];
  const bundle = (value: string): string => {
    const p = join(dir, `bundle-${String(Math.random()).slice(2, 8)}.json`);
    writeFileSync(p, JSON.stringify({ bundleVersion: 0, authorizedIssuers: [{ issuerId: "pem-cli", keyVersion: 0 }], publicKeysByKeyId: { [KID]: value }, revokedKeyIds: [] }));
    return p;
  };
  return { dir, payload, signBase, bundle };
}

test("Ed25519 PKCS#8 PEM: sign gives the same bytes as the hex seed, and the bundle may hold the SPKI PEM public key", () => {
  const { dir, signBase, bundle } = setup();
  try {
    const k = edKeys();
    const pemFile = join(dir, "ed.pem"); writeFileSync(pemFile, k.privPem);
    const hexFile = join(dir, "ed.hex"); writeFileSync(hexFile, hex(k.seed));
    const a = join(dir, "a.cose"); const b = join(dir, "b.cose");
    assert.equal(cli([...signBase(pemFile), "--output", a]).code, 0);
    assert.equal(cli([...signBase(hexFile), "--output", b]).code, 0);
    assert.deepEqual(Array.from(readFileSync(a)), Array.from(readFileSync(b)), "Ed25519 is deterministic: PEM and hex seed give identical receipts");
    const v = cli(["verify", a, "--bundle", bundle(k.pubPem), "--signer-key-id", "pem-cli:0", "--json"]);
    assert.equal(v.code, 0, v.stdout + v.stderr);
    assert.equal((JSON.parse(v.stdout) as { composite: boolean }).composite, true);
    // explicit --key-format pem works too
    assert.equal(cli([...signBase(pemFile), "--key-format", "pem", "--output", join(dir, "c.cose")]).code, 0);
  } finally { done(dir); }
});

test("P-256 PEM (PKCS#8 and SEC1): sign --alg ES256 verifies against the SPKI PEM bundle key and against the raw point", () => {
  const { dir, signBase, bundle } = setup();
  try {
    const k = p256Keys();
    for (const [name, text] of [["pkcs8", k.pkcs8], ["sec1", k.sec1]] as const) {
      const f = join(dir, `${name}.pem`); writeFileSync(f, text);
      const out = join(dir, `${name}.cose`);
      const s = cli([...signBase(f), "--alg", "ES256", "--output", out]);
      assert.equal(s.code, 0, s.stderr);
      for (const pub of [k.pubPem, hex(k.pubPoint)]) {
        const v = cli(["verify", out, "--bundle", bundle(pub), "--signer-key-id", "pem-cli:0", "--json"]);
        assert.equal(v.code, 0, v.stdout + v.stderr);
        assert.equal((JSON.parse(v.stdout) as { composite: boolean }).composite, true);
      }
    }
  } finally { done(dir); }
});

test("PEM refusals write no file: key type does not match --alg, encrypted PEM, two blocks, garbage, RSA, --key-format pem on a hex file", () => {
  const { dir, signBase } = setup();
  try {
    const ed = edKeys(); const ec = p256Keys();
    const out = join(dir, "x.cose");
    const put = (name: string, text: string): string => { const f = join(dir, name); writeFileSync(f, text); return f; };
    const cases: Array<[string, string[], RegExp]> = [
      ["P-256 PEM with the default alg", [...signBase(put("ec.pem", ec.pkcs8))], /P-256.*--alg ES256 or ESP256/],
      ["Ed25519 PEM with --alg ES256", [...signBase(put("ed.pem", ed.privPem)), "--alg", "ES256"], /Ed25519.*EdDSA/],
      ["encrypted PEM", [...signBase(put("enc.pem", "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIBvTBX\n-----END ENCRYPTED PRIVATE KEY-----\n"))], /encrypted/i],
      ["two PEM blocks", [...signBase(put("two.pem", ed.privPem + ed.privPem))], /exactly one/i],
      ["garbage PEM", [...signBase(put("bad.pem", "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"))], /PEM/],
      ["--key-format pem on a hex file", [...signBase(put("k.hex", hex(ed.seed))), "--key-format", "pem"], /PEM/],
    ];
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
    cases.push(["RSA PEM", [...signBase(put("rsa.pem", rsa.privateKey.export({ format: "pem", type: "pkcs8" }).toString()))], /unsupported|Ed25519|P-256/i]);
    for (const [label, args, re] of cases) {
      const r = cli([...args, "--output", out]);
      assert.notEqual(r.code, 0, label);
      assert.match(r.stderr, re, label + ": " + r.stderr);
      assert.equal(existsSync(out), false, label + " must not write a file");
    }
  } finally { done(dir); }
});

test("bundle PEM public keys: P-384 and RSA are refused when the bundle loads; hex still works", () => {
  const { dir, signBase, bundle } = setup();
  try {
    const k = edKeys();
    const keyFile = join(dir, "ed.hex"); writeFileSync(keyFile, hex(k.seed));
    const out = join(dir, "r.cose");
    assert.equal(cli([...signBase(keyFile), "--output", out]).code, 0);
    assert.equal(cli(["verify", out, "--bundle", bundle(hex(k.pub)), "--signer-key-id", "pem-cli:0"]).code, 0);
    const p384 = generateKeyPairSync("ec", { namedCurve: "secp384r1" }).publicKey.export({ format: "pem", type: "spki" }).toString();
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ format: "pem", type: "spki" }).toString();
    for (const pem of [p384, rsa, "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"]) {
      const v = cli(["verify", out, "--bundle", bundle(pem), "--signer-key-id", "pem-cli:0"]);
      assert.notEqual(v.code, 0);
      assert.match(v.stderr, /bundle: publicKeysByKeyId/);
    }
  } finally { done(dir); }
});

test("cosign --alg ES256 with a P-256 PEM key appends a verifying ES256 signer to a mixed COSE_Sign receipt", () => {
  const { dir } = setup();
  try {
    const A: KeyId = { issuerId: "body-a", keyVersion: 0 };
    const sk = new Uint8Array(32).map((_, i) => i + 1);
    const pk = ed25519PublicKey(sk);
    const first = issueMixedMultiSignerAttestation({
      signer: { kind: "ed25519", issuerId: A.issuerId, keyVersion: 0, secretKey: sk, publicKey: pk },
      nonce: new Uint8Array(16).fill(1), counter: 1n, timestamp: "2026-06-01T00:00:00Z", bundleVersion: 0, payload: new Uint8Array([9, 9]),
      streamId: "pem-cli-cosign-sequence", // S8-28 step 4: cosign refuses an input that carries no stream ID
    });
    const input = join(dir, "in.cose"); writeFileSync(input, first);
    const ec = p256Keys();
    const keyFile = join(dir, "co.pem"); writeFileSync(keyFile, ec.pkcs8);
    const out = join(dir, "out.cose");
    const r = cli(["cosign", "--input", input, "--key", keyFile, "--issuer", "cosigner-es", "--alg", "ES256", "--output", out]);
    assert.equal(r.code, 0, r.stderr);
    const env = parseCoseSign(new Uint8Array(readFileSync(out)));
    assert.deepEqual(env.signatures.map((s) => parseSignerProtectedHeaders(s.signProtectedHeaders).alg), [-8, -7]);
    const bundle: TrustAnchorBundle = {
      bundleVersion: 0, authorizedIssuers: [A],
      publicKeysByKeyId: new Map([[serializeKeyId(A), pk], [serializeKeyId({ issuerId: "cosigner-es", keyVersion: 0 }), ec.pubPoint]]),
      revokedKeyIds: new Set<string>(),
    };
    const v = verifyMultiSignerReceipt(new Uint8Array(readFileSync(out)), bundle);
    assert.equal(v.composite, true, JSON.stringify(v));
    // Ed25519 cosign is unchanged
    const ed = edKeys();
    const out2 = join(dir, "out2.cose");
    const keyEd = join(dir, "co-ed.pem"); writeFileSync(keyEd, ed.privPem);
    assert.equal(cli(["cosign", "--input", out, "--key", keyEd, "--issuer", "cosigner-ed", "--output", out2]).code, 0);
    // a P-256 PEM without --alg ES256 is refused
    const out3 = join(dir, "out3.cose");
    const bad = cli(["cosign", "--input", input, "--key", keyFile, "--issuer", "cosigner-x", "--output", out3]);
    assert.notEqual(bad.code, 0);
    assert.equal(existsSync(out3), false);
    void es256GenerateKeyPair;
  } finally { done(dir); }
});
