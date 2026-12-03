// SPDX-License-Identifier: Apache-2.0
// Browser/edge ESM smoke proof for @blackbox/core.
//
// This test imports the BUNDLED browser-target ESM artifact (not the
// TypeScript source) and exercises sign -> verify -> tamper ->
// cryptographic SIGNATURE_INVALID using only Uint8Array values. The
// bundle is then statically scanned for the absence of Node built-in
// references, and its byte size is asserted under 250 KB.
//
// This test runs in Node only because Node is the host that executes
// node:test. What it proves is that the bundle CONTENT is browser/edge
// ESM compatible (no node:* references, no Node globals like Buffer or
// process), not that any specific non-Node runtime has been exercised.
// No WASM module is produced or imported by this test.

import assert from "node:assert/strict";
import { test } from "node:test";
import { readFileSync, statSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const BUNDLE_PATH = resolve(THIS_DIR, "..", "dist", "browser", "blackbox-core.js");
const BUNDLE_URL = "file://" + BUNDLE_PATH.replace(/\\/g, "/");

// Dynamic import of the built browser bundle. The bundle is a plain ESM
// JavaScript file produced by esbuild; importing it from Node executes
// JS exactly as a browser would.
const core: typeof import("../src/index.ts") = await import(BUNDLE_URL);
const {
  ed25519PublicKey,
  serializeKeyId,
  issueAttestation,
  issueMultiSignerAttestation,
  cosignAttestation,
  verifyAttestation,
  verifyMultiSignerReceipt,
  parseEnvelope,
  buildCoseSign1,
  receiptContentHash,
} = core;

test("browser bundle: sign -> verify -> tamper -> cryptographic SIGNATURE_INVALID", () => {
  // 1. Deterministic 32-byte secret key built with only Uint8Array.
  const secret = new Uint8Array(32);
  for (let i = 0; i < 32; i++) secret[i] = i + 1;

  // 2. Public key via the bundled API.
  const pub = ed25519PublicKey(secret);

  // 3. Trust anchor bundle.
  const keyId = { issuerId: "browser-smoke", keyVersion: 0 };
  const trustAnchorBundle = {
    bundleVersion: 0,
    authorizedIssuers: [keyId],
    publicKeysByKeyId: new Map([[serializeKeyId(keyId), pub]]),
    revokedKeyIds: new Set<string>(),
  };

  // 4. Sign — payload is the single byte CBOR map(0) (well-formed CBOR).
  const envelope = issueAttestation({
    issuerId: keyId.issuerId,
    keyVersion: keyId.keyVersion,
    secretKey: secret,
    publicKey: pub,
    nonce: new Uint8Array(16),
    counter: 1n,
    timestamp: "2026-06-04T00:00:00Z",
    bundleVersion: 0,
    payload: new Uint8Array([0xa0]),
    streamId: "browser-smoke-sequence", // S8-28 step 5: public issuance requires the caller's stream ID (names the sequence)
  });
  assert.ok(envelope.length > 0, "envelope must be non-empty");

  // 5. Verify clean envelope.
  const clean = verifyAttestation(envelope, keyId, trustAnchorBundle);

  // 6. composite === true and every axis passes.
  assert.equal(clean.composite, true, "clean composite must be true");
  for (const axis of [
    "cryptographic",
    "semantic",
    "authorization",
    "temporal",
    "revocation",
  ] as const) {
    assert.equal(clean.axes[axis], true, `axis ${axis} must pass on clean envelope`);
  }

  // 7. Parse envelope.
  const env = parseEnvelope(envelope);

  // 8. Flip the final byte of the signature only.
  const tamperedSig = new Uint8Array(env.signature);
  const lastIdx = tamperedSig.length - 1;
  tamperedSig[lastIdx] = (tamperedSig[lastIdx] ?? 0) ^ 0xff;

  // 9. Rebuild envelope with tampered signature; COSE_Sign1 frame stays
  //    well-formed so a parse-failure would be incorrect.
  const tamperedEnvelope = buildCoseSign1(
    env.protectedHeaders,
    env.payload,
    tamperedSig,
  );

  // 10. Verify tampered envelope.
  const fail = verifyAttestation(tamperedEnvelope, keyId, trustAnchorBundle);

  // 11. Composite false, cryptographic axis fails with SIGNATURE_INVALID,
  //     and no axis reports ENVELOPE_PARSE_FAILED.
  assert.equal(fail.composite, false, "composite must be false after tamper");
  assert.equal(
    fail.axes.cryptographic,
    false,
    "cryptographic axis must fail after signature tamper",
  );

  const sigErr = fail.perAxisErrors.find(
    (e) => e.axis === "cryptographic" && e.code === "SIGNATURE_INVALID",
  );
  assert.ok(sigErr, "expected cryptographic axis error SIGNATURE_INVALID");

  for (const e of fail.perAxisErrors) {
    assert.notEqual(
      e.code,
      "ENVELOPE_PARSE_FAILED",
      `unexpected parse failure on axis ${e.axis}: ${e.message}`,
    );
  }
});

test("browser bundle: multi-signer issuance + cosign + verifyMultiSignerReceipt", () => {
  // Body issuer keypair.
  const bodySecret = new Uint8Array(32);
  for (let i = 0; i < 32; i++) bodySecret[i] = (i + 7) & 0xff;
  const bodyPublic = ed25519PublicKey(bodySecret);
  // Cosigner keypair.
  const coSecret = new Uint8Array(32);
  for (let i = 0; i < 32; i++) coSecret[i] = (i + 41) & 0xff;
  const coPublic = ed25519PublicKey(coSecret);

  const bodyKeyId = { issuerId: "browser-body", keyVersion: 0 };
  const coKeyId = { issuerId: "browser-co", keyVersion: 0 };
  const bundle = {
    bundleVersion: 0,
    authorizedIssuers: [bodyKeyId, coKeyId],
    publicKeysByKeyId: new Map([
      [serializeKeyId(bodyKeyId), bodyPublic],
      [serializeKeyId(coKeyId), coPublic],
    ]),
    revokedKeyIds: new Set<string>(),
  };

  // Mint multi-signer envelope with body issuer + 1 cosigner at issuance.
  const envelope = issueMultiSignerAttestation({
    issuerId: bodyKeyId.issuerId,
    keyVersion: bodyKeyId.keyVersion,
    secretKey: bodySecret,
    publicKey: bodyPublic,
    nonce: new Uint8Array(16),
    counter: 7n,
    timestamp: "2026-06-05T00:00:00Z",
    bundleVersion: 0,
    payload: new Uint8Array([0xa0]),
    streamId: "browser-smoke-multi-sequence", // S8-28 step 5: public issuance requires the caller's stream ID
    cosigners: [
      {
        issuerId: coKeyId.issuerId,
        keyVersion: coKeyId.keyVersion,
        secretKey: coSecret,
        publicKey: coPublic,
      },
    ],
  });

  const r1 = verifyMultiSignerReceipt(envelope, bundle);
  assert.equal(r1.composite, true);
  assert.equal(r1.perSigner.length, 2);
  for (const p of r1.perSigner) {
    assert.equal(p.cryptographic, true);
    assert.equal(p.semantic, true);
  }

  // Append a third cosigner via cosignAttestation.
  const co2Secret = new Uint8Array(32);
  for (let i = 0; i < 32; i++) co2Secret[i] = (i + 99) & 0xff;
  const co2Public = ed25519PublicKey(co2Secret);
  const co2KeyId = { issuerId: "browser-co2", keyVersion: 0 };
  const bundle2 = {
    bundleVersion: 0,
    authorizedIssuers: [bodyKeyId, coKeyId, co2KeyId],
    publicKeysByKeyId: new Map([
      [serializeKeyId(bodyKeyId), bodyPublic],
      [serializeKeyId(coKeyId), coPublic],
      [serializeKeyId(co2KeyId), co2Public],
    ]),
    revokedKeyIds: new Set<string>(),
  };
  const cosigned = cosignAttestation(envelope, {
    issuerId: co2KeyId.issuerId,
    keyVersion: co2KeyId.keyVersion,
    secretKey: co2Secret,
    publicKey: co2Public,
  });
  const r2 = verifyMultiSignerReceipt(cosigned, bundle2);
  assert.equal(r2.composite, true);
  assert.equal(r2.perSigner.length, 3);

  // receiptContentHash MUST be byte-identical before and after cosign.
  const h1 = receiptContentHash(envelope);
  const h2 = receiptContentHash(cosigned);
  for (let i = 0; i < 32; i++) {
    assert.equal(h1[i], h2[i], `receiptContentHash byte ${String(i)} differs`);
  }
});

test("browser bundle: no Node built-ins in bundle text", () => {
  const bundleText = readFileSync(BUNDLE_PATH, "utf8");
  // Each forbidden token is a literal substring search against the bundle
  // text. A match here indicates a Node-only API leaked into the browser
  // bundle and would cause a runtime failure outside Node.
  const forbidden: ReadonlyArray<string> = [
    "node:fs",
    "node:path",
    "node:crypto",
    "node:os",
    'require("node:',
    "require('node:",
    "Buffer.",
    "process.",
    "fetch(",
    "http.",
    "https.",
    "WebSocket",
  ];
  const hits: Array<string> = [];
  for (const token of forbidden) {
    if (bundleText.includes(token)) hits.push(token);
  }
  assert.equal(
    hits.length,
    0,
    `browser bundle must not contain Node built-ins; found: ${hits.join(", ")}`,
  );
});

test("browser bundle: size under 250 KB", () => {
  const size = statSync(BUNDLE_PATH).size;
  console.log(
    `# browser bundle size: ${size} bytes (~${(size / 1024).toFixed(1)} KB)`,
  );
  assert.ok(
    size < 250 * 1024,
    `bundle size ${size} bytes (~${(size / 1024).toFixed(1)} KB) exceeds 250 KB target`,
  );
});
