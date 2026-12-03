// SPDX-License-Identifier: Apache-2.0
// The five tool handlers called directly (no protocol layer): behaviour, limits and redaction.
import assert from "node:assert/strict";
import { test } from "node:test";

import { McpServerError, MCP_ERROR } from "../src/errors.ts";
import { LIMITS } from "../src/schemas/limits.ts";
import { redactSecrets, REDACTED_SENTINEL } from "../src/security/redact.ts";
import { checkChain } from "../src/tools/check-chain.ts";
import { checkReplay } from "../src/tools/check-replay.ts";
import { inspectReceipt } from "../src/tools/inspect-receipt.ts";
import { verifyReceipt } from "../src/tools/verify-receipt.ts";
import { bundleToParams, bytesToHex, chainHash, issueTestReceipt, makeTestBundle, makeTestKey } from "./helpers.ts";

const KEY = makeTestKey(1, "mcp-issuer");
const BUNDLE = makeTestBundle(KEY);
const SIGNER = { issuerId: "mcp-issuer", keyVersion: 0 };
const enc = (b: Uint8Array) => ({ encoding: "hex", value: bytesToHex(b) });
const code = (fn: () => unknown): number | undefined => {
  try { fn(); } catch (e) { return e instanceof McpServerError ? e.code : -1; }
  return undefined;
};

test("inspect_receipt returns sizes and normalized protected headers, never key material", () => {
  const r = issueTestReceipt(KEY, 0, { streamId: "s1" });
  const out = inspectReceipt({ receipt: enc(r) });
  assert.equal(out.envelope.signatureByteLength, 64);
  assert.equal(out.protectedHeaders["issuerId"], "mcp-issuer");
  assert.equal(out.protectedHeaders["alg"], -8);
  assert.doesNotMatch(JSON.stringify(out), new RegExp(bytesToHex(KEY.secretKey)));
});

test("verify_receipt: a good receipt passes with replay not_evaluated; a tampered one fails the cryptographic axis only as data", () => {
  const r = issueTestReceipt(KEY, 0);
  const params = { receipt: enc(r), signerKeyId: SIGNER, trustAnchorBundle: bundleToParams(BUNDLE) };
  const good = verifyReceipt(params);
  assert.equal(good.composite, true, JSON.stringify(good.perAxisErrors));
  assert.equal(good.axes.replay, "not_evaluated");
  const bad = Uint8Array.from(r); bad[bad.length - 1] = (bad[bad.length - 1] ?? 0) ^ 1;
  const t = verifyReceipt({ ...params, receipt: enc(bad) });
  assert.equal(t.composite, false);
  assert.equal(t.axes.cryptographic, false);
  assert.ok(t.perAxisErrors.some((e) => e.code === "SIGNATURE_INVALID"));
});

test("verify_receipt refuses oversized and malformed input with structured codes", () => {
  const bundle = bundleToParams(BUNDLE);
  const big = { encoding: "hex", value: "00".repeat(LIMITS.MAX_RECEIPT_BYTES + 1) };
  assert.equal(code(() => verifyReceipt({ receipt: big, signerKeyId: SIGNER, trustAnchorBundle: bundle })), MCP_ERROR.OVERSIZED_INPUT);
  assert.equal(code(() => verifyReceipt({ receipt: { encoding: "hex", value: "zz" }, signerKeyId: SIGNER, trustAnchorBundle: bundle })), MCP_ERROR.MALFORMED_INPUT);
  assert.equal(code(() => verifyReceipt({ receipt: { encoding: "utf8", value: "00" }, signerKeyId: SIGNER, trustAnchorBundle: bundle })), MCP_ERROR.MALFORMED_INPUT);
  assert.equal(code(() => verifyReceipt({ receipt: enc(new Uint8Array([1])), signerKeyId: { issuerId: "x", keyVersion: -1 }, trustAnchorBundle: bundle })), MCP_ERROR.MALFORMED_INPUT);
});

test("check_chain: a linked pair passes, a broken link fails, and an over-long list is refused before any crypto", () => {
  const r1 = issueTestReceipt(KEY, 0, { streamId: "c", counter: 1n, nonceSeedValue: 1, prevHash: null });
  const r2 = issueTestReceipt(KEY, 0, { streamId: "c", counter: 2n, nonceSeedValue: 2, prevHash: chainHash(r1) });
  const r2bad = issueTestReceipt(KEY, 0, { streamId: "c", counter: 2n, nonceSeedValue: 3, prevHash: new Uint8Array(32).fill(9) });
  const base = { signerKeyId: SIGNER, trustAnchorBundle: bundleToParams(BUNDLE) };
  const ok = checkChain({ ...base, receipts: [enc(r1), enc(r2)] });
  assert.equal(ok.chain, true); assert.equal(ok.composite, true); assert.equal(ok.receiptCount, 2);
  const bad = checkChain({ ...base, receipts: [enc(r1), enc(r2bad)] });
  assert.equal(bad.chain, false); assert.ok(bad.chainErrors.length > 0);
  assert.equal(code(() => checkChain({ ...base, receipts: Array.from({ length: LIMITS.MAX_CHAIN_LENGTH + 1 }, () => enc(r1)) })), MCP_ERROR.CHAIN_LIMIT_EXCEEDED);
});

test("check_replay normalizes the scope, checks the shape of an attempt and never records", () => {
  const out = checkReplay({ scope: { issuerKeyId: SIGNER, streamId: "stream-9" }, attempt: { nonce: "00".repeat(16), counter: "12" } });
  assert.equal(out.mode, "read_only_inspection");
  assert.equal(out.stateMutation, false);
  assert.equal(out.attempt?.nonceByteLength, 16);
  assert.equal(out.attempt?.counter, "12");
  assert.equal(code(() => checkReplay({ scope: { issuerKeyId: SIGNER, streamId: "s" }, attempt: { nonce: "00", counter: "-1" } })), MCP_ERROR.MALFORMED_INPUT);
});

test("redactSecrets masks secret-named fields, omits byte fields and bounds depth", () => {
  const out = redactSecrets({ ok: 1, secretKey: "x", nested: { Password: "p", fine: [1, { apiKey: "k" }] }, bytes: new Uint8Array(3) }) as Record<string, unknown>;
  assert.equal(out["secretKey"], REDACTED_SENTINEL);
  assert.equal((out["nested"] as Record<string, unknown>)["Password"], REDACTED_SENTINEL);
  assert.deepEqual(out["bytes"], { encoding: "hex", byteLength: 3, omitted: true });
  let deep: unknown = 1; for (let i = 0; i < 20; i++) deep = { a: deep };
  assert.match(JSON.stringify(redactSecrets(deep)), /REDACTED/);
});
