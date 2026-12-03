// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol.
// ORDER GROUP 1 Stage 2 (#5, wording only): the shipped server's verify_receipt result says in plain words that verifying is not
// authorizing and that only the gate allows an action. No behaviour change: structuredContent keeps exactly its keys and values, and
// the leading text item stays the JSON of structuredContent; the wording is a second text item. Driven as an external client: the
// shipped bin is spawned and spoken to over stdio JSON-RPC (as gap1-b-mcp-gate-tool.test.ts does). Synthetic key only.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { ed25519PublicKey, issueAttestation, serializeKeyId } from "@blackbox/core";

const SERVER_DIR = join(dirname(fileURLToPath(import.meta.url)), "..");
const BIN = join(SERVER_DIR, "bin", "blackbox-mcp-server.mjs");
type Json = Record<string, unknown>;

async function callVerify(args: Json): Promise<Json> {
  const srv = spawn(process.execPath, [BIN], { cwd: SERVER_DIR, stdio: ["pipe", "pipe", "pipe"] });
  let buf = ""; const waiters = new Map<number, (m: Json) => void>(); let id = 0;
  srv.stdout.on("data", (d: Buffer) => {
    buf += d.toString("utf8"); let i: number;
    while ((i = buf.indexOf("\n")) >= 0) { const line = buf.slice(0, i); buf = buf.slice(i + 1); if (!line.trim()) continue;
      const m = JSON.parse(line) as Json; const w = waiters.get(m["id"] as number); if (w !== undefined) { waiters.delete(m["id"] as number); w(m); } }
  });
  const rpc = (method: string, params: unknown): Promise<Json> => new Promise((res, rej) => {
    const n = ++id; waiters.set(n, res); srv.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: n, method, params }) + "\n");
    setTimeout(() => rej(new Error(`timeout ${method}`)), 20000);
  });
  try {
    await rpc("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "c7-wording", version: "0" } });
    srv.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
    return (await rpc("tools/call", { name: "verify_receipt", arguments: args }))["result"] as Json;
  } finally {
    srv.stdin.end();
    await new Promise<void>((res) => { srv.on("exit", () => res()); setTimeout(res, 10000); });
  }
}

const sk = new Uint8Array(32).map((_, i) => (i * 7 + 5) & 0xff);
const pk = ed25519PublicKey(sk);
const KID = { issuerId: "c7-mcp-w", keyVersion: 0 };
const receipt = issueAttestation({ ...KID, secretKey: sk, publicKey: pk, nonce: new Uint8Array(16).fill(0x37), counter: 1n,
  timestamp: "2026-11-25T00:00:00Z", bundleVersion: 0, payload: new Uint8Array([7, 7]), streamId: "c7-mcp-w-stream" });
const ARGS = { receipt: { encoding: "hex", value: Buffer.from(receipt).toString("hex") }, signerKeyId: KID,
  trustAnchorBundle: { bundleVersion: 0, authorizedIssuers: [KID], publicKeysByKeyId: { [serializeKeyId(KID)]: Buffer.from(pk).toString("hex") }, revokedKeyIds: [] } };
const NOTE = /verifying is not authorizing\. Only the Blackbox gate allows an action\./i;

let cached: Promise<Json> | undefined;
const result = (): Promise<Json> => (cached ??= callVerify(ARGS));

test("C7-W MCP: verify_receipt's result carries the plain wording that verifying is not authorizing and only the gate allows", async () => {
  const r = await result();
  const texts = (r["content"] as Array<{ type: string; text: string }>).filter((c) => c.type === "text").map((c) => c.text);
  assert.ok(texts.some((t) => NOTE.test(t)), `no wording in ${JSON.stringify(texts)}`);
});

test("C7-W MCP control: structuredContent keeps exactly its keys, and the leading text item is still its JSON (no behaviour change)", async () => {
  const r = await result();
  const sc = r["structuredContent"] as Json;
  assert.deepEqual(Object.keys(sc).sort(), ["authoritative", "authorityStatus", "axes", "composite", "perAxisErrors", "trustAnchorSource"]);
  assert.equal(sc["composite"], true);
  assert.equal(sc["authoritative"], false);
  const lead = (r["content"] as Array<{ text: string }>)[0]?.text ?? "";
  assert.deepEqual(JSON.parse(lead), sc);
  assert.doesNotMatch(JSON.stringify(sc), NOTE);
});
