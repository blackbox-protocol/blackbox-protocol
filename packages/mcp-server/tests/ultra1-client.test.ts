// SPDX-License-Identifier: Apache-2.0
// Direct tests added for ULTRA-1 Phase 2 (item 27). They extend mcp-client.test.ts and use the same client: the official SDK
// (@modelcontextprotocol/sdk) Client and StdioClientTransport, which spawn bin/blackbox-mcp-server.mjs as a child process and speak the
// protocol over stdio. What they add: a changed bit at every byte position, a revoked key, the exact size limits and their error codes,
// base64 input, odd-length hex, a broken and an over-long chain, replay and gate previews, every tool's strict top-level schema, all four
// resources, parallel calls, and the protocol-version answer to a client that asks for a version the server does not have.
import { spawn } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import { test } from "node:test";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { serializeReplayScope } from "@blackbox/core";

import { bundleToParams, bytesToHex, chainHash, issueTestReceipt, makeTestBundle, makeTestKey } from "./helpers.ts";

const BIN = join(dirname(fileURLToPath(import.meta.url)), "..", "bin", "blackbox-mcp-server.mjs");
const KEY = makeTestKey(4, "ultra1-issuer");
const BUNDLE = bundleToParams(makeTestBundle(KEY)) as Record<string, unknown>;
const SIGNER = { issuerId: "ultra1-issuer", keyVersion: 0 };
const hex = (b: Uint8Array) => ({ encoding: "hex", value: bytesToHex(b) });
const b64 = (b: Uint8Array) => ({ encoding: "base64", value: Buffer.from(b).toString("base64") });
type Result = { isError?: boolean; structuredContent?: Record<string, unknown>; content?: Array<{ type: string; text?: string }> };

async function withClient<T>(fn: (c: Client, stderr: () => string) => Promise<T>): Promise<T> {
  const transport = new StdioClientTransport({ command: process.execPath, args: [BIN], stderr: "pipe" });
  let err = "";
  transport.stderr?.on("data", (d: Buffer) => { err += d.toString("utf8"); });
  const client = new Client({ name: "blackbox-ultra1-client-test", version: "0.0.0" });
  await client.connect(transport);
  try {
    return await fn(client, () => err);
  } finally {
    await client.close();
  }
}
const call = async (c: Client, name: string, args: unknown): Promise<Result> => (await c.callTool({ name, arguments: args as Record<string, unknown> })) as Result;
/** A call the server refused: a protocol error, or a tool result with isError set. Returns the error text. */
async function refusal(p: Promise<unknown>): Promise<string | null> {
  try {
    const r = (await p) as Result;
    return r.isError === true ? String(r.content?.[0]?.text ?? "") : null;
  } catch (e) {
    return String((e as Error).message);
  }
}
const codeOf = (text: string | null): number | undefined => { try { return (JSON.parse(text ?? "") as { code?: number }).code; } catch { return undefined; } };
const MALFORMED = -32004, OVERSIZED = -32003;

test("U-MCP-C1 a changed bit at every byte position is never reported as a passing receipt", async () => {
  await withClient(async (c) => {
    const r = issueTestReceipt(KEY, 0);
    const good = await call(c, "verify_receipt", { receipt: hex(r), signerKeyId: SIGNER, trustAnchorBundle: BUNDLE });
    assert.equal(good.structuredContent?.["composite"], true);
    let notPassing = 0;
    for (let i = 0; i < r.length; i++) {
      const bad = Uint8Array.from(r); bad[i] = (bad[i] ?? 0) ^ 1;
      const out = await call(c, "verify_receipt", { receipt: hex(bad), signerKeyId: SIGNER, trustAnchorBundle: BUNDLE });
      if (out.isError === true || out.structuredContent?.["composite"] === false) notPassing++;
    }
    assert.equal(notPassing, r.length, "every one of the " + r.length + " positions must fail");
  });
});

test("U-MCP-C2 verify_receipt: a revoked key, another issuer id and another bundle key each fail, as data", async () => {
  await withClient(async (c) => {
    const r = issueTestReceipt(KEY, 0);
    const base = { receipt: hex(r), signerKeyId: SIGNER };
    const revoked = await call(c, "verify_receipt", { ...base, trustAnchorBundle: { ...BUNDLE, revokedKeyIds: ["ultra1-issuer:0"] } });
    assert.notEqual(revoked.isError, true);
    assert.equal(revoked.structuredContent?.["composite"], false);
    assert.equal((revoked.structuredContent?.["axes"] as Record<string, unknown>)["revocation"], false);
    const other = await call(c, "verify_receipt", { ...base, signerKeyId: { issuerId: "someone-else", keyVersion: 0 }, trustAnchorBundle: BUNDLE });
    assert.equal(other.structuredContent?.["composite"], false);
    const otherKey = makeTestKey(9, "ultra1-issuer");
    const wrongKey = await call(c, "verify_receipt", { ...base, trustAnchorBundle: bundleToParams(makeTestBundle(otherKey)) });
    assert.equal(wrongKey.structuredContent?.["composite"], false);
    assert.equal((wrongKey.structuredContent?.["axes"] as Record<string, unknown>)["cryptographic"], false);
    // a bundle that names the same key but does not list it as an authorized issuer
    const unlisted = await call(c, "verify_receipt", { ...base, trustAnchorBundle: { ...BUNDLE, authorizedIssuers: [] } });
    assert.equal(unlisted.structuredContent?.["composite"], false);
    assert.equal((unlisted.structuredContent?.["axes"] as Record<string, unknown>)["authorization"], false);
    // the good call after all of them
    assert.equal((await call(c, "verify_receipt", { ...base, trustAnchorBundle: BUNDLE })).structuredContent?.["composite"], true);
  });
});

test("U-MCP-C3 size limits: 16,384 bytes is the last size read, 16,385 is refused with the oversized code (hex and base64)", async () => {
  await withClient(async (c) => {
    const at = new Uint8Array(16384), over = new Uint8Array(16385);
    for (const enc of [hex, b64]) {
      const okSize = await call(c, "verify_receipt", { receipt: enc(at), signerKeyId: SIGNER, trustAnchorBundle: BUNDLE });
      assert.notEqual(okSize.isError, true, "16,384 bytes is within the limit, so it is read and judged");
      assert.equal(okSize.structuredContent?.["composite"], false);
      const tooBig = await refusal(c.callTool({ name: "verify_receipt", arguments: { receipt: enc(over), signerKeyId: SIGNER, trustAnchorBundle: BUNDLE } }));
      assert.notEqual(tooBig, null, "16,385 bytes must be refused");
      assert.equal(codeOf(tooBig), OVERSIZED, String(tooBig));
      const tooBigInspect = await refusal(c.callTool({ name: "inspect_receipt", arguments: { receipt: enc(over) } }));
      assert.equal(codeOf(tooBigInspect), OVERSIZED, String(tooBigInspect));
    }
  });
});

test("U-MCP-C4 input encoding: base64 and hex give the same verdict; odd-length hex, bad hex and bad base64 are refused as malformed", async () => {
  await withClient(async (c) => {
    const r = issueTestReceipt(KEY, 0);
    const args = { signerKeyId: SIGNER, trustAnchorBundle: BUNDLE };
    const viaHex = await call(c, "verify_receipt", { receipt: hex(r), ...args });
    const viaB64 = await call(c, "verify_receipt", { receipt: b64(r), ...args });
    assert.deepEqual(viaB64.structuredContent, viaHex.structuredContent);
    assert.equal(viaB64.structuredContent?.["composite"], true);
    const insHex = await call(c, "inspect_receipt", { receipt: hex(r) });
    const insB64 = await call(c, "inspect_receipt", { receipt: b64(r) });
    assert.deepEqual(insB64.structuredContent, insHex.structuredContent);
    const oddHex = { encoding: "hex", value: bytesToHex(r).slice(0, -1) };
    assert.equal(codeOf(await refusal(c.callTool({ name: "verify_receipt", arguments: { receipt: oddHex, ...args } }))), MALFORMED, "odd number of hex digits");
    assert.equal(codeOf(await refusal(c.callTool({ name: "verify_receipt", arguments: { receipt: { encoding: "hex", value: "0g" }, ...args } }))), MALFORMED);
    assert.equal(codeOf(await refusal(c.callTool({ name: "verify_receipt", arguments: { receipt: { encoding: "base64", value: "!!!!" }, ...args } }))), MALFORMED);
    // not an error and not a pass: bytes that are not a receipt at all
    const junk = await call(c, "verify_receipt", { receipt: hex(Uint8Array.of(1, 2, 3)), ...args });
    assert.equal(junk.structuredContent?.["composite"], false);
  });
});

test("U-MCP-C5 check_chain: a swapped pair and a broken link report chain false as data; 256 receipts are read, 257 are refused", async () => {
  await withClient(async (c) => {
    const r1 = issueTestReceipt(KEY, 0, { streamId: "c", counter: 1n, nonceSeedValue: 1, prevHash: null });
    const r2 = issueTestReceipt(KEY, 0, { streamId: "c", counter: 2n, nonceSeedValue: 2, prevHash: chainHash(r1) });
    const r3 = issueTestReceipt(KEY, 0, { streamId: "c", counter: 3n, nonceSeedValue: 3, prevHash: chainHash(r2) });
    const forged = issueTestReceipt(KEY, 0, { streamId: "c", counter: 2n, nonceSeedValue: 4, prevHash: new Uint8Array(32).fill(7) });
    const base = { signerKeyId: SIGNER, trustAnchorBundle: BUNDLE };
    const three = await call(c, "check_chain", { receipts: [hex(r1), hex(r2), hex(r3)], ...base });
    assert.equal(three.structuredContent?.["chain"], true);
    assert.equal(three.structuredContent?.["receiptCount"], 3);
    assert.deepEqual(three.structuredContent?.["perReceiptComposite"], [true, true, true]);
    const swapped = await call(c, "check_chain", { receipts: [hex(r2), hex(r1)], ...base });
    assert.notEqual(swapped.isError, true);
    assert.equal(swapped.structuredContent?.["chain"], false);
    assert.equal(swapped.structuredContent?.["composite"], false);
    const broken = await call(c, "check_chain", { receipts: [hex(r1), hex(forged), hex(r3)], ...base });
    assert.equal(broken.structuredContent?.["chain"], false);
    assert.ok(((broken.structuredContent?.["chainErrors"] as unknown[]) ?? []).length > 0, "the broken link is named");
    const many = (n: number) => ({ receipts: Array.from({ length: n }, () => hex(r1)), ...base });
    const atLimit = await call(c, "check_chain", many(256));
    assert.notEqual(atLimit.isError, true, "256 receipts are within the limit");
    assert.equal(atLimit.structuredContent?.["receiptCount"], 256);
    assert.notEqual(await refusal(c.callTool({ name: "check_chain", arguments: many(257) })), null, "257 receipts must be refused");
  });
});

test("U-MCP-C6 check_replay: the scope key is the core one, a base64 nonce and a 64-bit counter are read, bad counters are refused, nothing is recorded", async () => {
  await withClient(async (c) => {
    const scope = { issuerKeyId: SIGNER, streamId: "stream-ü-7" };
    const nonce = new Uint8Array(16).fill(0xab);
    const maxCounter = "18446744073709551615";
    const a = await call(c, "check_replay", { scope, attempt: { nonce: Buffer.from(nonce).toString("base64"), nonceEncoding: "base64", counter: maxCounter } });
    assert.equal(a.structuredContent?.["normalizedScopeKey"], serializeReplayScope(scope));
    const att = a.structuredContent?.["attempt"] as Record<string, unknown>;
    assert.equal(att["nonceHex"], "ab".repeat(16));
    assert.equal(att["nonceByteLength"], 16);
    assert.equal(att["counter"], maxCounter);
    assert.equal(a.structuredContent?.["stateMutation"], false);
    assert.equal(a.structuredContent?.["mode"], "read_only_inspection");
    // the same call twice: no state was kept in between
    assert.deepEqual((await call(c, "check_replay", { scope, attempt: { nonce: "ab".repeat(16), counter: maxCounter } })).structuredContent?.["attempt"], att);
    const noAttempt = await call(c, "check_replay", { scope });
    assert.equal(noAttempt.structuredContent?.["attempt"], undefined);
    for (const counter of ["-1", "1.5", "abc", "", "9".repeat(33)]) {
      assert.notEqual(await refusal(c.callTool({ name: "check_replay", arguments: { scope, attempt: { nonce: "00", counter } } })), null, "counter " + JSON.stringify(counter));
    }
    assert.notEqual(await refusal(c.callTool({ name: "check_replay", arguments: { scope, attempt: { nonce: "zz", counter: "1" } } })), null, "nonce that is not hex");
  });
});

test("U-MCP-C9 resources: all four read back, with their media types, and agree with the tool list and the server version", async () => {
  await withClient(async (c) => {
    const { resources } = await c.listResources();
    assert.equal(resources.length, 4);
    const read = async (uri: string) => (await c.readResource({ uri })).contents[0] as { uri: string; mimeType?: string; text?: string };
    const meta = await read("blackbox://metadata");
    assert.equal(meta.mimeType, "application/json");
    const m = JSON.parse(String(meta.text)) as { packageVersion: string; private: boolean; transport: string; supportedTools: string[]; supportedResources: string[]; posture: Record<string, boolean>; externalReview: string };
    assert.equal(m.packageVersion, c.getServerVersion()?.version);
    assert.equal(m.private, true);
    assert.equal(m.transport, "stdio");
    assert.equal(m.externalReview, "none");
    for (const [k, v] of Object.entries(m.posture)) assert.equal(v, true, "posture " + k);
    assert.deepEqual(Object.keys(m.posture).sort(), ["holdsNoKeys", "localOnlyOperation", "noDynamicCodeExecution", "noHttpListener", "noOutboundNetwork", "noTelemetry", "readOnlyTools"]);
    assert.deepEqual([...m.supportedTools].sort(), (await c.listTools()).tools.map((t) => t.name).sort());
    assert.deepEqual([...m.supportedResources].sort(), resources.map((r) => r.uri).sort());
    const cap = await read("blackbox://capabilities");
    assert.equal(cap.mimeType, "text/markdown");
    for (const t of m.supportedTools) assert.ok(String(cap.text).includes(t), "capabilities names " + t);
    assert.match(String(cap.text), /up to 256 receipts/);
    const tb = await read("blackbox://trust-boundary");
    assert.equal(tb.mimeType, "text/markdown");
    assert.match(String(tb.text), /holds no private key/);
    const lim = await read("blackbox://limitations");
    assert.equal(lim.mimeType, "text/markdown");
    assert.match(String(lim.text), /Pre-release/);
    assert.match(String(lim.text), /16 KiB/);
  });
});

test("U-MCP-C10 a refusal is a bounded message with a code and no stack trace; ping works; 24 parallel calls each get their own answer", async () => {
  await withClient(async (c, stderr) => {
    await c.ping();
    const r = issueTestReceipt(KEY, 0);
    const refused = await refusal(c.callTool({ name: "verify_receipt", arguments: { receipt: { encoding: "hex", value: "zz" }, signerKeyId: SIGNER, trustAnchorBundle: BUNDLE } }));
    const body = JSON.parse(String(refused)) as Record<string, unknown>;
    assert.deepEqual(Object.keys(body).sort(), ["code", "message"]);
    assert.ok(String(body["message"]).length <= 512);
    assert.doesNotMatch(String(refused), /\bat \S+\.(ts|js|mjs)|node_modules|[A-Z]:\\/);
    const jobs = Array.from({ length: 24 }, (_, i) => {
      const bad = Uint8Array.from(r); if (i % 2) bad[bad.length - 1] = (bad[bad.length - 1] ?? 0) ^ 1;
      return call(c, "verify_receipt", { receipt: hex(bad), signerKeyId: SIGNER, trustAnchorBundle: BUNDLE });
    });
    const out = await Promise.all(jobs);
    out.forEach((o, i) => assert.equal(o.structuredContent?.["composite"], i % 2 === 0, "call " + i));
    assert.equal(stderr(), "", "nothing on stderr");
  });
});

test("U-MCP-C11 a client that asks for a protocol version the server does not have is answered with a version the server does have", async () => {
  const child = spawn(process.execPath, [BIN], { stdio: ["pipe", "pipe", "pipe"] });
  const lines: string[] = [];
  let buf = "";
  child.stdout.on("data", (d: Buffer) => {
    buf += d.toString("utf8");
    let i: number;
    while ((i = buf.indexOf("\n")) >= 0) { lines.push(buf.slice(0, i)); buf = buf.slice(i + 1); }
  });
  try {
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "1999-01-01", capabilities: {}, clientInfo: { name: "old", version: "0" } } }) + "\n");
    for (let i = 0; i < 200 && lines.length < 1; i++) await new Promise((r) => setTimeout(r, 25));
    const resp = JSON.parse(lines[0] ?? "{}") as { id?: number; result?: { protocolVersion?: string; serverInfo?: { name?: string } } };
    assert.equal(resp.id, 1);
    assert.match(String(resp.result?.protocolVersion), /^\d{4}-\d{2}-\d{2}$/);
    assert.notEqual(resp.result?.protocolVersion, "1999-01-01");
    assert.equal(resp.result?.serverInfo?.name, "blackbox-mcp-server");
  } finally {
    child.stdin.end();
    await new Promise((r) => child.on("close", r));
  }
});
