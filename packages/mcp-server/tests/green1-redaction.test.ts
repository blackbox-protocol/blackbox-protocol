// SPDX-License-Identifier: Apache-2.0
// GREEN-1 item 27: the output-redaction step of the server's tool wrapper, tested at the function level.
// No tool of the server returns a secret-named field, so a protocol-level test cannot see whether the wrapper redacts.
// These tests call the wrapper the server registers every tool through (wrapToolHandler) and its result builder
// (redactedToolResult) with handler results that DO carry such fields, so removing the redaction step fails them.
import { test } from "node:test";
import assert from "node:assert/strict";
import { McpServerError, MCP_ERROR } from "../src/errors.ts";
import { REDACTED_SENTINEL } from "../src/security/redact.ts";
import { redactedToolResult, wrapToolHandler } from "../src/server.ts";

const SECRET = "s3cr3t-value-that-must-not-leave";

const leaky = () => ({
  verdict: "pass",
  secretKey: new Uint8Array(32).fill(7),
  password: SECRET,
  nested: { apiKey: SECRET, client_secret: SECRET, keep: "visible" },
  list: [{ sessionToken: SECRET }, { private_key: SECRET }],
  bytes: Uint8Array.of(1, 2, 3),
  counter: 12n,
});

test("G1-MCP-R1 the wrapper redacts secret-named fields at every depth and never puts the secret in the text", () => {
  const out = wrapToolHandler(() => leaky())({});
  assert.equal(out.isError, undefined);
  const s = out.structuredContent as Record<string, any>;
  assert.equal(s["verdict"], "pass");
  assert.equal(s["secretKey"], REDACTED_SENTINEL);
  assert.equal(s["password"], REDACTED_SENTINEL);
  assert.equal(s["nested"]["apiKey"], REDACTED_SENTINEL);
  assert.equal(s["nested"]["client_secret"], REDACTED_SENTINEL);
  assert.equal(s["nested"]["keep"], "visible");
  assert.equal(s["list"][0]["sessionToken"], REDACTED_SENTINEL);
  assert.equal(s["list"][1]["private_key"], REDACTED_SENTINEL);
  assert.equal(out.content.length, 1);
  assert.equal(out.content[0]!.text, JSON.stringify(s), "the text form is the redacted structure");
  assert.equal(out.content[0]!.text.includes(SECRET), false, "the secret value is not in the text");
});

test("G1-MCP-R2 byte arrays are replaced by their length and bigints become strings (no raw bytes leave)", () => {
  const s = redactedToolResult(leaky()).structuredContent as Record<string, any>;
  assert.deepEqual(s["bytes"], { encoding: "hex", byteLength: 3, omitted: true });
  assert.equal(s["counter"], "12");
  assert.equal(JSON.stringify(s).includes("7,7,7"), false);
});

test("G1-MCP-R3 a result without secret fields passes unchanged (control)", () => {
  const r = { verdict: "fail", axes: { cryptographic: true, revocation: false }, errors: ["E1"] };
  const out = wrapToolHandler(() => r)({});
  assert.deepEqual(out.structuredContent, r);
  assert.equal(out.content[0]!.text, JSON.stringify(r));
});

test("G1-MCP-R4 failures: a server error keeps its code and a bounded message; any other throw is a generic -32603 with no stack", () => {
  const known = wrapToolHandler(() => { throw new McpServerError(MCP_ERROR.MALFORMED_INPUT, "bad input " + "x".repeat(5000)); })({});
  assert.equal(known.isError, true);
  assert.equal(known.structuredContent, undefined);
  const kb = JSON.parse(known.content[0]!.text) as { code: number; message: string };
  assert.equal(kb.code, MCP_ERROR.MALFORMED_INPUT);
  assert.ok(kb.message.length < 5000);
  const other = wrapToolHandler(() => { throw new Error("boom " + SECRET); })({});
  assert.deepEqual(JSON.parse(other.content[0]!.text), { code: -32603, message: "internal error" });
  assert.equal(other.content[0]!.text.includes(SECRET), false);
});
