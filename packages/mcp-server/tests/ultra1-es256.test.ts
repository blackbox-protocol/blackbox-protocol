// SPDX-License-Identifier: Apache-2.0
// Direct tests added for ULTRA-1 Phase 2 (item 29): an ES256 / ESP256 receipt through the MCP server, both through the tool handler and through a
// real MCP client over stdio (the official SDK client spawns the bin). Before this file the ES256-through-MCP check was a one-off script in the
// final-check log only; the committed MCP tests used Ed25519 receipts.
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import { test } from "node:test";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { ES256_ALG, ESP256_ALG, ed25519PublicKey, serializeKeyId } from "@blackbox/core";
import { es256GenerateKeyPair } from "@blackbox/core/es256-node";

import { verifyReceipt } from "../src/tools/verify-receipt.ts";
import { bytesToHex, nonceSeed, secretSeed } from "./helpers.ts";
// S8-28 step 5: the internal legacy entry (stream ID optional); listed in packages/core/LEGACY-ISSUANCE-CALLERS.md
import { issueEs256Attestation } from "../../core/src/index.ts";

const BIN = join(dirname(fileURLToPath(import.meta.url)), "..", "bin", "blackbox-mcp-server.mjs");
const SIGNER = { issuerId: "es-issuer", keyVersion: 0 };
const enc = (b: Uint8Array) => ({ encoding: "hex", value: bytesToHex(b) });

function es256Receipt(kp: ReturnType<typeof es256GenerateKeyPair>, alg: number): Uint8Array {
  return issueEs256Attestation({
    issuerId: SIGNER.issuerId, keyVersion: SIGNER.keyVersion, publicKey: kp.publicKey, sign: kp.sign, alg,
    nonce: nonceSeed(3), counter: 1n, timestamp: "2026-06-13T00:00:00Z", bundleVersion: 0, payload: new Uint8Array([0xa0]), streamId: "u1-es256",
  });
}
function bundleWith(publicKey: Uint8Array): Record<string, unknown> {
  return {
    bundleVersion: 0,
    authorizedIssuers: [SIGNER],
    publicKeysByKeyId: { [serializeKeyId(SIGNER)]: bytesToHex(publicKey) },
    revokedKeyIds: [],
  };
}
const flip = (r: Uint8Array): Uint8Array => { const b = Uint8Array.from(r); b[b.length - 1] = (b[b.length - 1] ?? 0) ^ 1; return b; };

test("U-MCP-1 verify_receipt handler: ES256 and ESP256 receipts pass every axis; a changed byte fails the cryptographic axis and names ES256", () => {
  for (const [alg, name] of [[ES256_ALG, "ES256"], [ESP256_ALG, "ESP256"]] as const) {
    const kp = es256GenerateKeyPair();
    const receipt = es256Receipt(kp, alg);
    const params = { receipt: enc(receipt), signerKeyId: SIGNER, trustAnchorBundle: bundleWith(kp.publicKey) };
    const good = verifyReceipt(params);
    assert.equal(good.composite, true, name + " " + JSON.stringify(good.perAxisErrors));
    assert.equal(good.axes.cryptographic, true);
    assert.equal(good.axes.replay, "not_evaluated");
    const bad = verifyReceipt({ ...params, receipt: enc(flip(receipt)) });
    assert.equal(bad.composite, false, name);
    assert.equal(bad.axes.cryptographic, false, name);
    assert.ok(bad.perAxisErrors.some((e) => e.code === "SIGNATURE_INVALID" && /(ES|ESP)256 verification failed|ES256/.test(e.message)), name + " " + JSON.stringify(bad.perAxisErrors));
  }
});

test("U-MCP-2 verify_receipt handler: another P-256 key, or a 32-byte Ed25519 key, in the bundle does not verify an ES256 receipt", () => {
  const kp = es256GenerateKeyPair(), other = es256GenerateKeyPair();
  const receipt = es256Receipt(kp, ES256_ALG);
  const base = { receipt: enc(receipt), signerKeyId: SIGNER };
  assert.equal(verifyReceipt({ ...base, trustAnchorBundle: bundleWith(kp.publicKey) }).composite, true);
  assert.equal(verifyReceipt({ ...base, trustAnchorBundle: bundleWith(other.publicKey) }).axes.cryptographic, false);
  const ed = ed25519PublicKey(secretSeed(5));
  const edResult = verifyReceipt({ ...base, trustAnchorBundle: bundleWith(ed) });
  assert.equal(edResult.axes.cryptographic, false);
  assert.equal(edResult.composite, false);
});

test("U-MCP-3 real MCP client over stdio: an ES256 receipt verifies through the server and a changed byte does not", async () => {
  const transport = new StdioClientTransport({ command: process.execPath, args: [BIN], stderr: "pipe" });
  const client = new Client({ name: "blackbox-ultra1-test-client", version: "0.0.0" });
  await client.connect(transport);
  try {
    const kp = es256GenerateKeyPair();
    const receipt = es256Receipt(kp, ES256_ALG);
    const args = { receipt: enc(receipt), signerKeyId: SIGNER, trustAnchorBundle: bundleWith(kp.publicKey) };
    const good = (await client.callTool({ name: "verify_receipt", arguments: args })) as { isError?: boolean; structuredContent?: { composite?: boolean; axes?: Record<string, unknown> } };
    assert.notEqual(good.isError, true);
    assert.equal(good.structuredContent?.composite, true);
    assert.equal(good.structuredContent?.axes?.["cryptographic"], true);
    const bad = (await client.callTool({ name: "verify_receipt", arguments: { ...args, receipt: enc(flip(receipt)) } })) as { isError?: boolean; structuredContent?: { composite?: boolean; axes?: Record<string, unknown> } };
    assert.notEqual(bad.isError, true, "a failed verification is a result, not a tool error");
    assert.equal(bad.structuredContent?.composite, false);
    assert.equal(bad.structuredContent?.axes?.["cryptographic"], false);
    const inspected = (await client.callTool({ name: "inspect_receipt", arguments: { receipt: enc(receipt) } })) as { structuredContent?: { protectedHeaders?: Record<string, unknown> } };
    assert.equal(inspected.structuredContent?.protectedHeaders?.["alg"], ES256_ALG);
  } finally {
    await client.close();
  }
});
