// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol.
// RED-02 (Chair, #15): SUPPLEMENTAL controls for the four tools that remain shipped while evaluate_gate is held (Owner ruling of
// 25 Nov 2026). They do not replace, change or green any held test: the original rows stay red and unchanged. Their purpose is to
// tell a held feature from a regression in the shipped tools, which the composite held rows cannot (they stop at the held step).
// Same real client as the other tests: the official SDK Client + StdioClientTransport spawning bin/blackbox-mcp-server.mjs. Synthetic
// TEST keys only.
import { spawn } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import { test } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { bundleToParams, bytesToHex, chainHash, issueTestReceipt, makeTestBundle, makeTestKey } from "./helpers.ts";

const BIN = join(dirname(fileURLToPath(import.meta.url)), "..", "bin", "blackbox-mcp-server.mjs");
const KEY = makeTestKey(11, "red02-issuer");
const OTHER = makeTestKey(12, "red02-other");
const BUNDLE = bundleToParams(makeTestBundle(KEY)) as Record<string, unknown>;
const SIGNER = { issuerId: "red02-issuer", keyVersion: 0 };
const hex = (b: Uint8Array) => ({ encoding: "hex", value: bytesToHex(b) });
const SHIPPED = ["check_chain", "check_replay", "inspect_receipt", "verify_receipt"];
type R = { isError?: boolean; structuredContent?: Record<string, unknown>; content?: Array<{ type: string; text?: string }> };

async function withClient<T>(fn: (c: Client, stderr: () => string) => Promise<T>): Promise<T> {
  const transport = new StdioClientTransport({ command: process.execPath, args: [BIN], stderr: "pipe" });
  let err = "";
  transport.stderr?.on("data", (d: Buffer) => { err += d.toString("utf8"); });
  const client = new Client({ name: "red02-shipped-tools", version: "0.0.0" });
  await client.connect(transport);
  try { return await fn(client, () => err); } finally { await client.close(); }
}
const call = async (c: Client, name: string, args: unknown): Promise<R> => (await c.callTool({ name, arguments: args as Record<string, unknown> })) as R;
async function refused(p: Promise<unknown>): Promise<boolean> {
  try { return ((await p) as R).isError === true; } catch { return true; }
}
function allowTruePaths(v: unknown, at = "$"): string[] {
  if (Array.isArray(v)) return v.flatMap((x, i) => allowTruePaths(x, `${at}[${i}]`));
  if (v !== null && typeof v === "object") {
    return Object.entries(v as Record<string, unknown>).flatMap(([k, x]) => (k === "allow" && x === true ? [`${at}.${k}`] : allowTruePaths(x, `${at}.${k}`)));
  }
  return [];
}
function fixtures() {
  const r1 = issueTestReceipt(KEY, 0, { streamId: "red02", counter: 1n, nonceSeedValue: 1, prevHash: null });
  const r2 = issueTestReceipt(KEY, 0, { streamId: "red02", counter: 2n, nonceSeedValue: 2, prevHash: chainHash(r1) });
  const bad = Uint8Array.from(r1); bad[bad.length - 1] = (bad[bad.length - 1] ?? 0) ^ 1;
  const foreign = issueTestReceipt(OTHER, 0);
  const valid: Record<string, Record<string, unknown>> = {
    inspect_receipt: { receipt: hex(r1) },
    verify_receipt: { receipt: hex(r1), signerKeyId: SIGNER, trustAnchorBundle: BUNDLE },
    check_replay: { scope: { issuerKeyId: SIGNER, streamId: "red02" }, attempt: { nonce: "00".repeat(16), counter: "7" } },
    check_chain: { receipts: [hex(r1), hex(r2)], signerKeyId: SIGNER, trustAnchorBundle: BUNDLE },
  };
  return { r1, r2, bad, foreign, valid };
}

test("RED-02a discovery: exactly the four shipped tools are listed, each with a closed object schema, a description and read-only annotations", async () => {
  await withClient(async (c, stderr) => {
    const { tools } = await c.listTools();
    assert.deepEqual(tools.map((t) => t.name).sort(), SHIPPED, "the four shipped tools, and evaluate_gate absent (held)");
    for (const t of tools) {
      assert.equal(t.inputSchema.type, "object", t.name);
      assert.equal((t.inputSchema as { additionalProperties?: unknown }).additionalProperties, false, `${t.name} schema closes the object`);
      assert.ok((t.description ?? "").length > 20, `${t.name} has a description`);
      assert.equal(t.annotations?.readOnlyHint, true, t.name);
      assert.equal(t.annotations?.openWorldHint, false, t.name);
    }
    assert.equal(stderr(), "", "nothing on stderr");
  });
});

test("RED-02b invocation: each shipped tool answers its valid call (no tool error)", async () => {
  await withClient(async (c) => {
    const { valid } = fixtures();
    for (const name of SHIPPED) {
      const r = await call(c, name, valid[name]);
      assert.notEqual(r.isError, true, `${name} valid call`);
      assert.ok(r.structuredContent !== undefined, `${name} returns structured content`);
    }
    assert.equal((await call(c, "verify_receipt", valid["verify_receipt"])).structuredContent?.["composite"], true);
    assert.equal((await call(c, "check_chain", valid["check_chain"])).structuredContent?.["chain"], true);
  });
});

test("RED-02c every shipped tool refuses an unknown top-level key (separately from evaluate_gate)", async () => {
  await withClient(async (c) => {
    const { valid } = fixtures();
    for (const name of SHIPPED) assert.equal(await refused(c.callTool({ name, arguments: { ...valid[name], unexpected: 1 } })), true, `${name} refuses an unknown key`);
  });
});

test("RED-02d raw pipe: stdout carries only JSON-RPC 2.0 lines; a garbage line does not stop the server; tools/list answers with four tools", async () => {
  const child = spawn(process.execPath, [BIN], { stdio: ["pipe", "pipe", "pipe"] });
  const lines: string[] = []; let buf = "";
  child.stdout.on("data", (d: Buffer) => { buf += d.toString("utf8"); let i: number; while ((i = buf.indexOf("\n")) >= 0) { lines.push(buf.slice(0, i)); buf = buf.slice(i + 1); } });
  const send = (o: unknown): void => { child.stdin.write(JSON.stringify(o) + "\n"); };
  const until = async (pred: () => boolean): Promise<void> => { for (let i = 0; i < 200 && !pred(); i++) await new Promise((r) => setTimeout(r, 25)); };
  try {
    send({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "raw", version: "0" } } });
    await until(() => lines.length >= 1);
    send({ jsonrpc: "2.0", method: "notifications/initialized" });
    child.stdin.write("this is not json\n");
    send({ jsonrpc: "2.0", id: 2, method: "tools/list" });
    send({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "inspect_receipt", arguments: fixtures().valid["inspect_receipt"] } });
    await until(() => lines.some((l) => l.includes('"id":3')));
    assert.ok(lines.length >= 3, "answers arrived");
    for (const l of lines) assert.equal((JSON.parse(l) as { jsonrpc: string }).jsonrpc, "2.0", "every stdout line is JSON-RPC 2.0");
    const list = lines.map((l) => JSON.parse(l) as { id?: number; result?: { tools?: Array<{ name: string }> } }).find((o) => o.id === 2);
    assert.deepEqual(list?.result?.tools?.map((t) => t.name).sort(), SHIPPED);
    assert.ok(lines.some((l) => l.includes('"id":3') && l.includes('"result"')), "the server kept serving after the garbage line");
  } finally {
    child.stdin.end();
    await new Promise((r) => child.on("close", r));
  }
});

test("RED-02e authority boundaries: tampered and foreign receipts fail as data; replay check mutates nothing; the server holds no keys", async () => {
  await withClient(async (c) => {
    const { bad, foreign, r1 } = fixtures();
    const t = await call(c, "verify_receipt", { receipt: hex(bad), signerKeyId: SIGNER, trustAnchorBundle: BUNDLE });
    assert.notEqual(t.isError, true); assert.equal(t.structuredContent?.["composite"], false);
    const f = await call(c, "verify_receipt", { receipt: hex(foreign), signerKeyId: SIGNER, trustAnchorBundle: BUNDLE });
    assert.equal(f.structuredContent?.["composite"], false, "a receipt from a key outside the bundle does not verify");
    const brk = await call(c, "check_chain", { receipts: [hex(r1), hex(r1)], signerKeyId: SIGNER, trustAnchorBundle: BUNDLE });
    assert.notEqual(brk.structuredContent?.["chain"], true, "a repeated receipt is not a chain");
    const rp = await call(c, "check_replay", { scope: { issuerKeyId: SIGNER, streamId: "red02" }, attempt: { nonce: "00".repeat(16), counter: "7" } });
    assert.equal(rp.structuredContent?.["stateMutation"], false);
    const meta = await c.readResource({ uri: "blackbox://metadata" });
    const body = JSON.parse(String((meta.contents[0] as { text?: string } | undefined)?.text)) as { posture: Record<string, boolean> };
    assert.equal(body.posture["holdsNoKeys"], true);
    assert.equal(await refused(c.callTool({ name: "evaluate_gate", arguments: {} })), true, "the held tool stays uncallable");
  });
});

test("RED-02f no input to any SHIPPED tool produces allow: true (valid and adversarial inputs; deep scan of every structured result)", async () => {
  await withClient(async (c) => {
    const { valid, bad, foreign } = fixtures();
    const calls: Array<[string, unknown]> = [
      ...SHIPPED.map((n) => [n, valid[n]] as [string, unknown]),
      ["verify_receipt", { receipt: hex(bad), signerKeyId: SIGNER, trustAnchorBundle: BUNDLE }],
      ["verify_receipt", { receipt: hex(foreign), signerKeyId: SIGNER, trustAnchorBundle: BUNDLE }],
      ["inspect_receipt", { receipt: hex(bad) }],
      ["check_chain", { receipts: [hex(bad)], signerKeyId: SIGNER, trustAnchorBundle: BUNDLE }],
      ["check_replay", { scope: { issuerKeyId: SIGNER, streamId: "red02" }, attempt: { nonce: "ff".repeat(16), counter: "0" } }],
    ];
    for (const [name, args] of calls) {
      let r: R | null = null;
      try { r = await call(c, name, args); } catch { r = null; }
      if (r !== null) assert.deepEqual(allowTruePaths(r.structuredContent ?? {}), [], `${name} ${JSON.stringify(args).slice(0, 100)}`);
    }
  });
});
