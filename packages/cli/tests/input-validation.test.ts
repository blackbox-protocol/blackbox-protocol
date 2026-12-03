// SPDX-License-Identifier: Apache-2.0
// Input-validation hardening tests for the CLI utility surface.
//
// Covers:
//   - hex codec: maximum input-length cap; happy-path 64-char keys still
//     succeed; oversized input rejected before allocation; malformed hex
//     still rejected.
//   - bounded file-read helper: rejects files larger than the cap before
//     loading into memory; respects an explicit max-bytes override;
//     validates the max-bytes flag value (integer, positive, safe).
//   - bundle key shape: rejects publicKeysByKeyId and revokedKeyIds entries
//     that do not match "<issuerId>:<keyVersion>"; happy-path valid bundles
//     still load.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { ed25519PublicKey, serializeKeyId } from "@blackbox/core";

import {
  DEFAULT_MAX_BYTES,
  parseMaxBytesFlag,
  readBoundedFile,
  validateMaxBytes,
} from "../src/util/bounded-read.ts";
import { hexToBytes, MAX_HEX_CHARS } from "../src/util/hex.ts";
import { loadTrustAnchorBundle } from "../src/util/bundle.ts";

function bytesToHexLocal(bytes: Uint8Array): string {
  let hex = "";
  for (const b of bytes) hex += b.toString(16).padStart(2, "0");
  return hex;
}

// --- hex codec length cap ----------------------------------------------------

test("hex cap: 64-char Ed25519 key hex decodes successfully", () => {
  const sample = "0".repeat(64);
  const out = hexToBytes(sample);
  assert.equal(out.length, 32);
});

test("hex cap: 32-char nonce hex decodes successfully", () => {
  const sample = "ab".repeat(16);
  const out = hexToBytes(sample);
  assert.equal(out.length, 16);
});

test("hex cap: over-cap input is rejected before decode", () => {
  const oversize = "0".repeat(MAX_HEX_CHARS + 2);
  assert.throws(
    () => hexToBytes(oversize),
    (err: unknown) => {
      assert.match((err as Error).message, /exceeds maximum length/);
      return true;
    },
  );
});

test("hex cap: malformed hex still rejected", () => {
  assert.throws(() => hexToBytes("zz"), /non-hex characters/);
  assert.throws(() => hexToBytes("abc"), /odd length/);
  assert.throws(() => hexToBytes(""), /empty/);
});

test("hex cap: non-string input rejected", () => {
  assert.throws(() => hexToBytes(undefined as unknown as string), /must be a string/);
});

// --- bounded file-read helper ------------------------------------------------

test("bounded-read: default cap is 64 MiB", () => {
  assert.equal(DEFAULT_MAX_BYTES, 67_108_864);
});

test("bounded-read: validateMaxBytes accepts positive safe integers", () => {
  assert.equal(validateMaxBytes(1), 1);
  assert.equal(validateMaxBytes(67_108_864), 67_108_864);
  assert.equal(validateMaxBytes(Number.MAX_SAFE_INTEGER), Number.MAX_SAFE_INTEGER);
});

test("bounded-read: validateMaxBytes rejects invalid values", () => {
  assert.throws(() => validateMaxBytes(0), /positive integer/);
  assert.throws(() => validateMaxBytes(-1), /positive integer/);
  assert.throws(() => validateMaxBytes(1.5), /integer/);
  assert.throws(() => validateMaxBytes(NaN), /finite number/);
  assert.throws(() => validateMaxBytes(Number.POSITIVE_INFINITY), /finite number/);
  assert.throws(() => validateMaxBytes(Number.MAX_SAFE_INTEGER + 2), /safe integer/);
});

test("bounded-read: parseMaxBytesFlag defaults to DEFAULT_MAX_BYTES", () => {
  assert.equal(parseMaxBytesFlag(undefined), DEFAULT_MAX_BYTES);
});

test("bounded-read: parseMaxBytesFlag parses a string positive integer", () => {
  assert.equal(parseMaxBytesFlag("4096"), 4096);
});

test("bounded-read: parseMaxBytesFlag rejects non-integer strings", () => {
  assert.throws(() => parseMaxBytesFlag("0"), /positive integer/);
  assert.throws(() => parseMaxBytesFlag("-1"), /positive integer/);
  assert.throws(() => parseMaxBytesFlag("1.5"), /integer/);
  assert.throws(() => parseMaxBytesFlag("abc"), /finite number/);
});

test("bounded-read: file at-or-below cap reads successfully", () => {
  const dir = mkdtempSync(join(tmpdir(), "blackbox-bounded-read-"));
  try {
    const path = join(dir, "small.bin");
    writeFileSync(path, Buffer.from([0x01, 0x02, 0x03]));
    const buf = readBoundedFile(path, { maxBytes: 64 });
    assert.equal(buf.length, 3);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("bounded-read: file over cap rejected before content load", () => {
  const dir = mkdtempSync(join(tmpdir(), "blackbox-bounded-read-over-"));
  try {
    const path = join(dir, "big.bin");
    writeFileSync(path, Buffer.alloc(1024, 0xab));
    assert.throws(
      () => readBoundedFile(path, { maxBytes: 256, label: "test file" }),
      (err: unknown) => {
        assert.match((err as Error).message, /test file exceeds maximum size of 256 bytes/);
        return true;
      },
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("bounded-read: nonexistent path rejected with stat error", () => {
  assert.throws(
    () => readBoundedFile(join(tmpdir(), "blackbox-no-such-file-x9q2.bin")),
    /cannot stat/,
  );
});

// --- bundle key shape --------------------------------------------------------

function writeBundle(dir: string, name: string, body: unknown): string {
  const path = join(dir, name);
  writeFileSync(path, JSON.stringify(body));
  return path;
}

function validKeyHex(): { keyId: string; hex: string } {
  const secret = new Uint8Array(32);
  for (let i = 0; i < 32; i++) secret[i] = (i + 7) & 0xff;
  const pk = ed25519PublicKey(secret);
  return {
    keyId: serializeKeyId({ issuerId: "bundle-test", keyVersion: 0 }),
    hex: bytesToHexLocal(pk),
  };
}

test("bundle shape: valid bundle loads with canonical key names", () => {
  const dir = mkdtempSync(join(tmpdir(), "blackbox-bundle-shape-"));
  try {
    const { keyId, hex } = validKeyHex();
    const path = writeBundle(dir, "ok.json", {
      bundleVersion: 0,
      authorizedIssuers: [{ issuerId: "bundle-test", keyVersion: 0 }],
      publicKeysByKeyId: { [keyId]: hex },
      revokedKeyIds: [],
    });
    const bundle = loadTrustAnchorBundle(path);
    assert.equal(bundle.bundleVersion, 0);
    const keys = bundle.publicKeysByKeyId;
    assert.ok(keys !== undefined, "publicKeysByKeyId must be present");
    assert.equal(keys.size, 1);
    assert.ok(keys.has(keyId));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("bundle shape: key name missing colon is rejected", () => {
  const dir = mkdtempSync(join(tmpdir(), "blackbox-bundle-nocolon-"));
  try {
    const { hex } = validKeyHex();
    const path = writeBundle(dir, "bad.json", {
      bundleVersion: 0,
      authorizedIssuers: [],
      publicKeysByKeyId: { "no-colon-here": hex },
    });
    assert.throws(
      () => loadTrustAnchorBundle(path),
      /must be "<issuerId>:<keyVersion>"/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("bundle shape: empty key name rejected", () => {
  const dir = mkdtempSync(join(tmpdir(), "blackbox-bundle-empty-"));
  try {
    const { hex } = validKeyHex();
    const path = writeBundle(dir, "bad.json", {
      bundleVersion: 0,
      authorizedIssuers: [],
      publicKeysByKeyId: { "": hex },
    });
    assert.throws(() => loadTrustAnchorBundle(path), /is empty/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("bundle shape: empty issuerId side rejected", () => {
  const dir = mkdtempSync(join(tmpdir(), "blackbox-bundle-empty-issuer-"));
  try {
    const { hex } = validKeyHex();
    const path = writeBundle(dir, "bad.json", {
      bundleVersion: 0,
      authorizedIssuers: [],
      publicKeysByKeyId: { ":0": hex },
    });
    assert.throws(() => loadTrustAnchorBundle(path), /issuerId is empty/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("bundle shape: non-integer keyVersion rejected", () => {
  const dir = mkdtempSync(join(tmpdir(), "blackbox-bundle-noninteger-"));
  try {
    const { hex } = validKeyHex();
    const path = writeBundle(dir, "bad.json", {
      bundleVersion: 0,
      authorizedIssuers: [],
      publicKeysByKeyId: { "issuer:abc": hex },
    });
    assert.throws(
      () => loadTrustAnchorBundle(path),
      /base-10 non-negative integer/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("bundle shape: negative keyVersion rejected", () => {
  const dir = mkdtempSync(join(tmpdir(), "blackbox-bundle-negative-"));
  try {
    const { hex } = validKeyHex();
    const path = writeBundle(dir, "bad.json", {
      bundleVersion: 0,
      authorizedIssuers: [],
      publicKeysByKeyId: { "issuer:-1": hex },
    });
    assert.throws(
      () => loadTrustAnchorBundle(path),
      /base-10 non-negative integer/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("bundle shape: decimal keyVersion rejected", () => {
  const dir = mkdtempSync(join(tmpdir(), "blackbox-bundle-decimal-"));
  try {
    const { hex } = validKeyHex();
    const path = writeBundle(dir, "bad.json", {
      bundleVersion: 0,
      authorizedIssuers: [],
      publicKeysByKeyId: { "issuer:1.5": hex },
    });
    assert.throws(
      () => loadTrustAnchorBundle(path),
      /base-10 non-negative integer/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("bundle shape: revokedKeyIds entries are also shape-validated", () => {
  const dir = mkdtempSync(join(tmpdir(), "blackbox-bundle-revoked-"));
  try {
    const { keyId, hex } = validKeyHex();
    const path = writeBundle(dir, "bad.json", {
      bundleVersion: 0,
      authorizedIssuers: [{ issuerId: "bundle-test", keyVersion: 0 }],
      publicKeysByKeyId: { [keyId]: hex },
      revokedKeyIds: ["not-canonical"],
    });
    assert.throws(
      () => loadTrustAnchorBundle(path),
      /revokedKeyIds\[0\] must be/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("bundle shape: bundle over max-bytes rejected", () => {
  const dir = mkdtempSync(join(tmpdir(), "blackbox-bundle-maxbytes-"));
  try {
    const { keyId, hex } = validKeyHex();
    const path = writeBundle(dir, "ok.json", {
      bundleVersion: 0,
      authorizedIssuers: [{ issuerId: "bundle-test", keyVersion: 0 }],
      publicKeysByKeyId: { [keyId]: hex },
    });
    assert.throws(
      () => loadTrustAnchorBundle(path, 32),
      /exceeds maximum size of 32 bytes/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
