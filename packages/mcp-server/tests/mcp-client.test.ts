// SPDX-License-Identifier: Apache-2.0
// The server through a real MCP client: the official SDK Client and StdioClientTransport spawn the bin as a child
// process and speak the protocol over stdio. Plus a raw-pipe test of what actually appears on stdout.
import { spawn, spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import { test } from "node:test";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

import { bundleToParams, bytesToHex, chainHash, issueTestReceipt, makeTestBundle, makeTestKey } from "./helpers.ts";

const BIN = join(dirname(fileURLToPath(import.meta.url)), "..", "bin", "blackbox-mcp-server.mjs");
const KEY = makeTestKey(2, "client-issuer");
const BUNDLE = bundleToParams(makeTestBundle(KEY));
const SIGNER = { issuerId: "client-issuer", keyVersion: 0 };
const enc = (b: Uint8Array) => ({ encoding: "hex", value: bytesToHex(b) });

async function withClient<T>(fn: (c: Client, stderr: () => string) => Promise<T>): Promise<T> {
  const transport = new StdioClientTransport({ command: process.execPath, args: [BIN], stderr: "pipe" });
  let err = "";
  transport.stderr?.on("data", (d: Buffer) => { err += d.toString("utf8"); });
  const client = new Client({ name: "blackbox-test-client", version: "0.0.0" });
  await client.connect(transport);
  try {
    return await fn(client, () => err);
  } finally {
    await client.close();
  }
}
// A refusal is either a protocol error (the call rejects) or a tool result with isError set.
async function refused(p: Promise<unknown>): Promise<boolean> {
  try {
    const r = (await p) as { isError?: boolean };
    return r.isError === true;
  } catch {
    return true;
  }
}
type ToolResult = { isError?: boolean; structuredContent?: Record<string, unknown>; content: Array<{ type: string; text?: string }> };

test("real client: initialize, server info, capabilities and negotiated protocol version", async () => {
  await withClient(async (c, stderr) => {
    const info = c.getServerVersion();
    assert.equal(info?.name, "blackbox-mcp-server");
    assert.equal(info?.version, "0.1.0");
    const caps = c.getServerCapabilities();
    assert.ok(caps?.tools, "tools capability");
    assert.ok(caps?.resources, "resources capability");
    assert.equal(stderr(), "", "nothing on stderr during a normal session");
  });
});

test("real client: verify_receipt passes a good receipt, reports a tampered one as data, and refuses malformed input", async () => {
  await withClient(async (c) => {
    const r = issueTestReceipt(KEY, 0);
    const good = (await c.callTool({ name: "verify_receipt", arguments: { receipt: enc(r), signerKeyId: SIGNER, trustAnchorBundle: BUNDLE } })) as ToolResult;
    assert.notEqual(good.isError, true);
    assert.equal(good.structuredContent?.["composite"], true);
    assert.equal(JSON.parse(good.content[0]?.text ?? "{}").composite, true, "text content mirrors structuredContent");
    const bad = Uint8Array.from(r); bad[bad.length - 1] = (bad[bad.length - 1] ?? 0) ^ 1;
    const t = (await c.callTool({ name: "verify_receipt", arguments: { receipt: enc(bad), signerKeyId: SIGNER, trustAnchorBundle: BUNDLE } })) as ToolResult;
    assert.notEqual(t.isError, true, "a failed verification is a result, not a tool error");
    assert.equal(t.structuredContent?.["composite"], false);
    assert.equal((t.structuredContent?.["axes"] as Record<string, unknown>)["cryptographic"], false);
    assert.equal(await refused(c.callTool({ name: "verify_receipt", arguments: { receipt: { encoding: "hex", value: "zz" }, signerKeyId: SIGNER, trustAnchorBundle: BUNDLE } })), true);
    assert.equal(await refused(c.callTool({ name: "verify_receipt", arguments: { receipt: enc(r), signerKeyId: SIGNER, trustAnchorBundle: BUNDLE, extra: 1 } })), true, "unknown top-level key refused");
    assert.equal(await refused(c.callTool({ name: "verify_receipt", arguments: { receipt: { encoding: "hex", value: "00".repeat(60000) }, signerKeyId: SIGNER, trustAnchorBundle: BUNDLE } })), true, "oversized receipt refused");
    // the server is still serving after the refusals
    assert.equal(((await c.callTool({ name: "verify_receipt", arguments: { receipt: enc(r), signerKeyId: SIGNER, trustAnchorBundle: BUNDLE } })) as ToolResult).structuredContent?.["composite"], true);
  });
});

test("real client: unknown tool is refused; resources list and read; unknown resource is refused", async () => {
  await withClient(async (c) => {
    assert.equal(await refused(c.callTool({ name: "sign_receipt", arguments: {} })), true);
    const { resources } = await c.listResources();
    assert.deepEqual(resources.map((r) => r.uri).sort(), ["blackbox://capabilities", "blackbox://limitations", "blackbox://metadata", "blackbox://trust-boundary"]);
    const meta = await c.readResource({ uri: "blackbox://metadata" });
    const body = JSON.parse(String((meta.contents[0] as { text?: string } | undefined)?.text)) as { posture: Record<string, boolean>; sdk: string };
    assert.equal(body.sdk, "@modelcontextprotocol/sdk");
    assert.equal(body.posture["holdsNoKeys"], true);
    const cap = await c.readResource({ uri: "blackbox://capabilities" });
    assert.match(String((cap.contents[0] as { text?: string } | undefined)?.text), /verify_receipt/);
    assert.equal(await refused(c.readResource({ uri: "blackbox://nope" })), true);
  });
});

test("the bin takes no arguments", () => {
  const r = spawnSync(process.execPath, [BIN, "--http"], { encoding: "utf8", timeout: 20_000 });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /stdio mode only/);
});
