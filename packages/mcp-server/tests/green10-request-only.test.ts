// SPDX-License-Identifier: Apache-2.0
// GREEN-10 Item 5 paths L2 (MCP verify_receipt) and L3 (MCP check_chain), at the real entry (the official SDK Client over stdio).
// (i) a key revoked by the supplied bundle is rejected; (ii) missing revocation evidence fails closed; (iii) an identity mismatch is
// rejected; (iv) replay: neither tool has a replay tracker (replay is reported not_evaluated, the result is never authoritative);
// (v) request-only: the result says authoritative=false / AWAITING-U2 / CALLER_SUPPLIED and nothing registry-backed (the tools take
// no registry and offer no way to state a required authority level: AWAITING-U2). Positive controls kept.
// Written before any Item-5 change and run on the unmodified sources first. Synthetic keys only.
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import { test } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { bundleToParams, bytesToHex, chainHash, issueTestReceipt, makeTestBundle, makeTestKey } from "./helpers.ts";

const BIN = join(dirname(fileURLToPath(import.meta.url)), "..", "bin", "blackbox-mcp-server.mjs");
const KEY = makeTestKey(12, "g10-ro-issuer");
const BUNDLE = bundleToParams(makeTestBundle(KEY)) as Record<string, unknown>;
const SIGNER = { issuerId: "g10-ro-issuer", keyVersion: 0 };
const hex = (b: Uint8Array) => ({ encoding: "hex", value: bytesToHex(b) });
type R = { isError?: boolean; structuredContent?: Record<string, unknown> };
async function withClient<T>(fn: (c: Client) => Promise<T>): Promise<T> {
  const transport = new StdioClientTransport({ command: process.execPath, args: [BIN], stderr: "pipe" });
  const client = new Client({ name: "g10-request-only", version: "0.0.0" });
  await client.connect(transport);
  try { return await fn(client); } finally { await client.close(); }
}
const call = async (c: Client, name: string, args: unknown): Promise<R> => (await c.callTool({ name, arguments: args as Record<string, unknown> })) as R;
const { revokedKeyIds: _r, ...NO_SET } = BUNDLE; void _r;
const requestOnly = (r: R, what: string): void => {
  assert.equal(r.structuredContent?.["authoritative"], false, what);
  assert.equal(r.structuredContent?.["authorityStatus"], "AWAITING-U2", what);
  assert.doesNotMatch(JSON.stringify(r.structuredContent), /registry/i, what);
};

test("L2 verify_receipt: positive control, then (i) revoked, (ii) missing evidence, (iii) identity mismatch all fail as data; (iv) replay not_evaluated; (v) request-only", async () => {
  await withClient(async (c) => {
    const r = issueTestReceipt(KEY, 0, { streamId: "g10-ro" });
    const ok = await call(c, "verify_receipt", { receipt: hex(r), signerKeyId: SIGNER, trustAnchorBundle: BUNDLE });
    assert.equal(ok.structuredContent?.["composite"], true);
    requestOnly(ok, "positive");
    assert.equal((ok.structuredContent?.["axes"] as Record<string, unknown>)["replay"], "not_evaluated", "(iv) no replay tracker at this tool");
    const rev = await call(c, "verify_receipt", { receipt: hex(r), signerKeyId: SIGNER, trustAnchorBundle: { ...BUNDLE, revokedKeyIds: ["g10-ro-issuer:0"] } });
    assert.equal(rev.structuredContent?.["composite"], false, "(i)");
    const miss = await call(c, "verify_receipt", { receipt: hex(r), signerKeyId: SIGNER, trustAnchorBundle: NO_SET });
    assert.equal(miss.structuredContent?.["composite"], false, "(ii)");
    const mm = await call(c, "verify_receipt", { receipt: hex(r), signerKeyId: { issuerId: "g10-other", keyVersion: 0 }, trustAnchorBundle: BUNDLE });
    assert.equal(mm.structuredContent?.["composite"], false, "(iii)");
    for (const x of [rev, miss, mm]) requestOnly(x, "negative rows");
  });
});

test("L3 check_chain: positive control, then (i) revoked, (ii) missing evidence, (iii) identity mismatch fail; (v) request-only", async () => {
  await withClient(async (c) => {
    const r1 = issueTestReceipt(KEY, 0, { streamId: "g10-roc", counter: 1n, nonceSeedValue: 1, prevHash: null });
    const r2 = issueTestReceipt(KEY, 0, { streamId: "g10-roc", counter: 2n, nonceSeedValue: 2, prevHash: chainHash(r1) });
    const args = { receipts: [hex(r1), hex(r2)], signerKeyId: SIGNER };
    const ok = await call(c, "check_chain", { ...args, trustAnchorBundle: BUNDLE });
    assert.equal(ok.structuredContent?.["composite"], true);
    requestOnly(ok, "positive");
    const rev = await call(c, "check_chain", { ...args, trustAnchorBundle: { ...BUNDLE, revokedKeyIds: ["g10-ro-issuer:0"] } });
    assert.equal(rev.structuredContent?.["composite"], false, "(i)");
    const miss = await call(c, "check_chain", { ...args, trustAnchorBundle: NO_SET });
    assert.equal(miss.structuredContent?.["composite"], false, "(ii)");
    const mm = await call(c, "check_chain", { ...args, signerKeyId: { issuerId: "g10-other", keyVersion: 0 }, trustAnchorBundle: BUNDLE });
    assert.equal(mm.structuredContent?.["composite"], false, "(iii)");
    for (const x of [rev, miss, mm]) requestOnly(x, "negative rows");
  });
});
