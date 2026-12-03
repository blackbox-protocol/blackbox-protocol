// SPDX-License-Identifier: Apache-2.0
// CLI-level smoke test: sign → verify (pass) → tamper → verify (fail) → inspect.
//
// Invokes the built dist/cli.js as a child process so the test exercises the
// actual production bundle (including esbuild output + shebang + arg parser).

import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import { test } from "node:test";

import {
  ed25519PublicKey,
  issueMultiSignerAttestation,
  receiptContentHash,
  serializeKeyId,
  type AxisVerdicts,
} from "@blackbox/core";

import { signWithImplOwnedKeyCleanup } from "../src/commands/sign.ts";
import { cosignWithImplOwnedKeyCleanup } from "../src/commands/cosign.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const CLI_PATH = join(__dirname, "..", "dist", "cli.js");

function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (const b of bytes) hex += b.toString(16).padStart(2, "0");
  return hex;
}

interface CliResult {
  code: number;
  stdout: string;
  stderr: string;
}

function runCli(args: ReadonlyArray<string>): CliResult {
  const r = spawnSync(process.execPath, [CLI_PATH, ...args], {
    encoding: "utf8",
    timeout: 30_000,
  });
  return { code: r.status ?? -1, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}

test("CLI smoke: top-level --help lists four subcommands", () => {
  const r = runCli(["--help"]);
  assert.equal(r.code, 0);
  assert.match(r.stdout, /\bsign\b/);
  assert.match(r.stdout, /\bverify\b/);
  assert.match(r.stdout, /\binspect\b/);
  assert.match(r.stdout, /\bcosign\b/);
});

test("CLI smoke: each subcommand --help exits 0 with usage", () => {
  for (const sub of ["sign", "verify", "inspect", "cosign"]) {
    const r = runCli([sub, "--help"]);
    assert.equal(r.code, 0, `${sub} --help should exit 0; stderr=${r.stderr}`);
    assert.match(r.stdout, /Usage:/);
  }
});

test("CLI smoke: sign → verify (pass) → tamper → verify (fail) → inspect", () => {
  const dir = mkdtempSync(join(tmpdir(), "blackbox-cli-smoke-"));
  try {
    // -- 1) Deterministic Ed25519 keypair, written as hex --
    const secretKey = new Uint8Array(32);
    for (let i = 0; i < 32; i++) secretKey[i] = i + 1;
    const publicKey = ed25519PublicKey(secretKey);

    const secretKeyPath = join(dir, "secret.hex");
    writeFileSync(secretKeyPath, bytesToHex(secretKey));

    // -- 2) Small payload --
    const payloadPath = join(dir, "payload.bin");
    writeFileSync(payloadPath, Buffer.from([0xde, 0xad, 0xbe, 0xef]));

    // -- 3) Trust anchor bundle JSON --
    const keyIdStr = serializeKeyId({ issuerId: "cli-smoke", keyVersion: 0 });
    const bundlePath = join(dir, "bundle.json");
    writeFileSync(
      bundlePath,
      JSON.stringify(
        {
          bundleVersion: 0,
          authorizedIssuers: [{ issuerId: "cli-smoke", keyVersion: 0 }],
          publicKeysByKeyId: { [keyIdStr]: bytesToHex(publicKey) },
          revokedKeyIds: [],
        },
        null,
        2,
      ),
    );

    // -- 4) blackbox sign --
    const envelopePath = join(dir, "envelope.cose");
    const signResult = runCli([
      "sign",
      "--payload", payloadPath,
      "--key", secretKeyPath,
      "--issuer", "cli-smoke",
      "--counter", "1",
      "--bundle-version", "0",
      "--key-version", "0",
      "--nonce", "00112233445566778899aabbccddeeff",
      "--timestamp", "2026-06-04T00:00:00Z",
      "--stream-id", "cli-smoke-sequence", // S8-28 step 4: the caller supplies the stream ID
      "--output", envelopePath,
    ]);
    assert.equal(signResult.code, 0, `sign exit code; stderr=${signResult.stderr}`);
    assert.match(signResult.stdout, /signed: wrote \d+ bytes/);
    console.log(`# SIGN_STDOUT: ${signResult.stdout.trim()}`);

    // -- 5) blackbox verify (success) --
    const verifyOk = runCli([
      "verify", envelopePath,
      "--bundle", bundlePath,
      "--signer-key-id", "cli-smoke:0",
    ]);
    assert.equal(verifyOk.code, 0, `verify-ok exit code; stderr=${verifyOk.stderr}; stdout=${verifyOk.stdout}`);
    assert.match(verifyOk.stdout, /composite: PASS/);
    for (const axis of ["cryptographic", "semantic", "authorization", "temporal", "revocation"]) {
      assert.match(verifyOk.stdout, new RegExp(`${axis}\\s*\\|\\s*pass`));
    }
    // Legacy receipt (the CLI sign command emits no streamId) reports replay
    // axis as "not_evaluated" under default legacy mode. Default chain mode
    // also reports chain axis as "not_evaluated".
    assert.match(verifyOk.stdout, /replay\s*\|\s*not_evaluated/);
    assert.match(verifyOk.stdout, /chain\s*\|\s*not_evaluated/);
    console.log(`# VERIFY_OK_STDOUT:\n${verifyOk.stdout}`);

    // -- 5b) blackbox verify --json (machine-readable) --
    const verifyJson = runCli([
      "verify", envelopePath,
      "--bundle", bundlePath,
      "--signer-key-id", "cli-smoke:0",
      "--json",
    ]);
    assert.equal(verifyJson.code, 0);
    const parsed = JSON.parse(verifyJson.stdout) as {
      composite: boolean;
      axes: AxisVerdicts;
      perAxisErrors: ReadonlyArray<unknown>;
    };
    assert.equal(parsed.composite, true);
    assert.equal(parsed.axes.cryptographic, true);
    assert.equal(parsed.axes.semantic, true);
    assert.equal(parsed.axes.authorization, true);
    assert.equal(parsed.axes.temporal, true);
    assert.equal(parsed.axes.revocation, true);
    // Legacy receipt: replay axis is "not_evaluated" sentinel; a
    // LEGACY_STREAM_ID_MISSING error is emitted but does not flip composite.
    assert.equal(parsed.axes.replay, "not_evaluated");
    // Default chain mode is "legacy" — chain axis is "not_evaluated" with no
    // chain-axis error emitted.
    assert.equal(parsed.axes.chain, "not_evaluated");
    assert.equal(
      parsed.perAxisErrors.length,
      1,
      "legacy receipt under default legacy mode emits exactly one replay-axis info error",
    );

    // -- 6) Tamper the last byte of the envelope --
    const original = new Uint8Array(readFileSync(envelopePath));
    const tampered = new Uint8Array(original);
    tampered[tampered.length - 1] = (tampered[tampered.length - 1] ?? 0) ^ 0xff;
    const tamperedPath = join(dir, "envelope.tampered.cose");
    writeFileSync(tamperedPath, tampered);

    // -- 7) blackbox verify (failure) --
    const verifyFail = runCli([
      "verify", tamperedPath,
      "--bundle", bundlePath,
      "--signer-key-id", "cli-smoke:0",
    ]);
    assert.notEqual(verifyFail.code, 0, "tampered envelope must produce non-zero exit code");
    assert.match(verifyFail.stdout, /composite: FAIL/);
    assert.match(verifyFail.stdout, /\bcryptographic\b\s*\|\s*FAIL/);
    assert.match(verifyFail.stdout, /\[cryptographic\] SIGNATURE_INVALID/);
    console.log(`# VERIFY_FAIL_STDOUT:\n${verifyFail.stdout}`);
    console.log(`# VERIFY_FAIL_EXIT: ${verifyFail.code}`);

    // -- 8) blackbox inspect (on the untampered envelope) --
    const inspectResult = runCli(["inspect", envelopePath]);
    assert.equal(inspectResult.code, 0, `inspect exit code; stderr=${inspectResult.stderr}`);
    assert.match(inspectResult.stdout, /issuer_id:\s+cli-smoke/);
    assert.match(inspectResult.stdout, /key_version:\s+0/);
    assert.match(inspectResult.stdout, /counter:\s+1/);
    assert.match(inspectResult.stdout, /timestamp:\s+2026-06-04T00:00:00Z/);
    assert.match(inspectResult.stdout, /bundle_version:\s+0/);
    assert.match(inspectResult.stdout, /signature bytes:\s+64/);
    assert.match(inspectResult.stdout, /alg:\s+-8/);
    assert.match(inspectResult.stdout, /nonce \(hex\):\s+00112233445566778899aabbccddeeff/);
    console.log(`# INSPECT_STDOUT:\n${inspectResult.stdout}`);

    console.log("# CLI smoke: all assertions passed.");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI smoke: cosign appends a signer and preserves receiptContentHash", () => {
  const dir = mkdtempSync(join(tmpdir(), "blackbox-cli-cosign-"));
  try {
    // Body issuer keypair.
    const bodySecret = new Uint8Array(32);
    for (let i = 0; i < 32; i++) bodySecret[i] = (i + 13) & 0xff;
    const bodyPublic = ed25519PublicKey(bodySecret);
    // Cosigner keypair (the one the CLI will append).
    const coSecret = new Uint8Array(32);
    for (let i = 0; i < 32; i++) coSecret[i] = (i + 31) & 0xff;

    // Mint a fresh multi-signer envelope (body issuer only) programmatically
    // — the CLI sign command emits COSE_Sign1; cosign operates on COSE_Sign.
    const envelope = issueMultiSignerAttestation({
      issuerId: "cli-cosign-body",
      keyVersion: 0,
      secretKey: bodySecret,
      publicKey: bodyPublic,
      nonce: new Uint8Array(16),
      counter: 1n,
      timestamp: "2026-06-05T00:00:00Z",
      bundleVersion: 0,
      payload: new Uint8Array([0xde, 0xad]),
      streamId: "cli-cosign-sequence", // S8-28 step 4: cosign refuses an input that carries no stream ID
    });
    const inputPath = join(dir, "envelope.cose-sign");
    writeFileSync(inputPath, envelope);

    const coKeyPath = join(dir, "co-secret.hex");
    writeFileSync(coKeyPath, bytesToHex(coSecret));

    const outputPath = join(dir, "envelope.cosigned.cose-sign");
    const r = runCli([
      "cosign",
      "--input", inputPath,
      "--key", coKeyPath,
      "--issuer", "cli-cosign-co",
      "--key-version", "0",
      "--output", outputPath,
    ]);
    assert.equal(r.code, 0, `cosign exit; stderr=${r.stderr}; stdout=${r.stdout}`);
    assert.match(r.stdout, /cosigned: wrote \d+ bytes/);

    // receiptContentHash MUST be byte-identical (signer-list independence).
    const before = receiptContentHash(envelope);
    const after = receiptContentHash(new Uint8Array(readFileSync(outputPath)));
    for (let i = 0; i < 32; i++) {
      assert.equal(before[i], after[i], `receiptContentHash byte ${String(i)} differs`);
    }

    // Cosigning the same envelope with the SAME cosigner key again must fail
    // (duplicate signer).
    const r2 = runCli([
      "cosign",
      "--input", outputPath,
      "--key", coKeyPath,
      "--issuer", "cli-cosign-co",
      "--key-version", "0",
      "--output", join(dir, "duplicate.cose-sign"),
    ]);
    assert.notEqual(r2.code, 0, "duplicate cosign should fail");
    assert.match(r2.stderr, /already present|duplicate/i);

    console.log("# CLI cosign smoke: passed");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("signWithImplOwnedKeyCleanup zeroizes impl-owned secretKey on success", () => {
  const dir = mkdtempSync(join(tmpdir(), "blackbox-cli-sign-cleanup-success-"));
  try {
    const secretKey = new Uint8Array(32);
    for (let i = 0; i < 32; i++) secretKey[i] = (i + 41) & 0xff;
    const outputPath = join(dir, "out.cose-sign1");
    const len = signWithImplOwnedKeyCleanup(secretKey, {
      issuerId: "cli-helper-sign-success",
      keyVersion: 0,
      nonce: new Uint8Array(16),
      counter: 0n,
      timestamp: "2026-06-01T00:00:00Z",
      bundleVersion: 0,
      payload: new Uint8Array([1, 2, 3, 4]),
      streamId: "cli-helper-sign-sequence", // S8-28 step 4: the caller supplies the stream ID
      outputPath,
    });
    assert.ok(len > 0, "envelope length must be positive on success");
    for (let i = 0; i < 32; i++) {
      assert.equal(secretKey[i], 0, `secretKey byte ${String(i)} not zeroized after successful sign`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("signWithImplOwnedKeyCleanup zeroizes impl-owned secretKey on failure (invalid key length)", () => {
  const dir = mkdtempSync(join(tmpdir(), "blackbox-cli-sign-cleanup-badkey-"));
  try {
    // Wrong-size impl-owned buffer — the helper must still zeroize it in its
    // finally block before re-raising.
    const secretKey = new Uint8Array(16);
    for (let i = 0; i < 16; i++) secretKey[i] = (i + 53) & 0xff;
    let threw = false;
    try {
      signWithImplOwnedKeyCleanup(secretKey, {
        issuerId: "cli-helper-sign-badkey",
        keyVersion: 0,
        nonce: new Uint8Array(16),
        counter: 0n,
        timestamp: "2026-06-01T00:00:00Z",
        bundleVersion: 0,
        payload: new Uint8Array([1, 2, 3, 4]),
        outputPath: join(dir, "should-not-be-written"),
      });
    } catch {
      threw = true;
    }
    assert.equal(threw, true, "expected error on invalid secret-key length");
    for (let i = 0; i < 16; i++) {
      assert.equal(secretKey[i], 0, `secretKey byte ${String(i)} not zeroized after key-length failure`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("signWithImplOwnedKeyCleanup zeroizes impl-owned secretKey on failure (post-key-creation pre-signing failure: invalid nonce length)", () => {
  const dir = mkdtempSync(join(tmpdir(), "blackbox-cli-sign-cleanup-badnonce-"));
  try {
    // Valid impl-owned secret-key buffer, but invalid nonce — the helper
    // must zeroize secretKey in its finally block before re-raising the
    // nonce-length error.
    const secretKey = new Uint8Array(32);
    for (let i = 0; i < 32; i++) secretKey[i] = (i + 67) & 0xff;
    let threw = false;
    try {
      signWithImplOwnedKeyCleanup(secretKey, {
        issuerId: "cli-helper-sign-badnonce",
        keyVersion: 0,
        nonce: new Uint8Array(8), // wrong size
        counter: 0n,
        timestamp: "2026-06-01T00:00:00Z",
        bundleVersion: 0,
        payload: new Uint8Array([1, 2, 3, 4]),
        outputPath: join(dir, "should-not-be-written"),
      });
    } catch {
      threw = true;
    }
    assert.equal(threw, true, "expected error on invalid nonce length");
    for (let i = 0; i < 32; i++) {
      assert.equal(secretKey[i], 0, `secretKey byte ${String(i)} not zeroized after nonce-length failure`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("cosignWithImplOwnedKeyCleanup zeroizes impl-owned secretKey on success", () => {
  const dir = mkdtempSync(join(tmpdir(), "blackbox-cli-cosign-cleanup-success-"));
  try {
    // Build a real multi-signer envelope to cosign against.
    const bodySecret = new Uint8Array(32);
    for (let i = 0; i < 32; i++) bodySecret[i] = (i + 13) & 0xff;
    const bodyPublic = ed25519PublicKey(bodySecret);
    const envelope = issueMultiSignerAttestation({
      issuerId: "cli-helper-cosign-body",
      keyVersion: 0,
      secretKey: bodySecret,
      publicKey: bodyPublic,
      nonce: new Uint8Array(16),
      counter: 1n,
      timestamp: "2026-06-05T00:00:00Z",
      bundleVersion: 0,
      payload: new Uint8Array([0xab, 0xcd]),
      streamId: "cli-helper-cosign-sequence", // S8-28 step 4: cosign keeps the input's stream ID and refuses an input without one
    });

    const coSecret = new Uint8Array(32);
    for (let i = 0; i < 32; i++) coSecret[i] = (i + 71) & 0xff;
    const outputPath = join(dir, "out.cose-sign");
    const len = cosignWithImplOwnedKeyCleanup(coSecret, {
      issuerId: "cli-helper-cosign-co",
      keyVersion: 0,
      envelopeBytes: envelope,
      outputPath,
    });
    assert.ok(len > envelope.length, "cosigned envelope length must grow");
    for (let i = 0; i < 32; i++) {
      assert.equal(coSecret[i], 0, `cosigner secretKey byte ${String(i)} not zeroized after successful cosign`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("cosignWithImplOwnedKeyCleanup zeroizes impl-owned secretKey on failure (invalid key length)", () => {
  const dir = mkdtempSync(join(tmpdir(), "blackbox-cli-cosign-cleanup-badkey-"));
  try {
    const coSecret = new Uint8Array(16);
    for (let i = 0; i < 16; i++) coSecret[i] = (i + 53) & 0xff;
    let threw = false;
    try {
      cosignWithImplOwnedKeyCleanup(coSecret, {
        issuerId: "cli-helper-cosign-badkey",
        keyVersion: 0,
        envelopeBytes: new Uint8Array([0x00, 0x01, 0x02]),
        outputPath: join(dir, "should-not-be-written"),
      });
    } catch {
      threw = true;
    }
    assert.equal(threw, true, "expected error on invalid cosigner secret-key length");
    for (let i = 0; i < 16; i++) {
      assert.equal(coSecret[i], 0, `cosigner secretKey byte ${String(i)} not zeroized after key-length failure`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("cosignWithImplOwnedKeyCleanup zeroizes impl-owned secretKey on failure (post-key-creation pre-signing failure: malformed envelope)", () => {
  const dir = mkdtempSync(join(tmpdir(), "blackbox-cli-cosign-cleanup-badenvelope-"));
  try {
    const coSecret = new Uint8Array(32);
    for (let i = 0; i < 32; i++) coSecret[i] = (i + 89) & 0xff;
    let threw = false;
    try {
      cosignWithImplOwnedKeyCleanup(coSecret, {
        issuerId: "cli-helper-cosign-badenvelope",
        keyVersion: 0,
        envelopeBytes: new Uint8Array([0x00, 0x01, 0x02, 0x03, 0x04]),
        outputPath: join(dir, "should-not-be-written"),
      });
    } catch {
      threw = true;
    }
    assert.equal(threw, true, "expected error on malformed envelope");
    for (let i = 0; i < 32; i++) {
      assert.equal(coSecret[i], 0, `cosigner secretKey byte ${String(i)} not zeroized after malformed-envelope failure`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

