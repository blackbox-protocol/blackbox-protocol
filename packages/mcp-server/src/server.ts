// SPDX-License-Identifier: Apache-2.0
//
// Blackbox MCP server on the official MCP TypeScript SDK (@modelcontextprotocol/sdk).
//
// The SDK owns the protocol: initialize and version negotiation, tools/list, tools/call, resources/list and
// resources/read, JSON-RPC framing, schema validation of tool input. This module registers five read-only tools
// and four static resources; the tool logic lives in ./tools and is unchanged from the earlier hand-written server.
//
// A tool failure is returned as an MCP tool result with isError set (the client sees the code and a bounded
// message); an unexpected exception returns a generic message and never a stack trace.

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

import { McpServerError, safeErrorMessage } from "./errors.ts";
import { redactSecrets } from "./security/redact.ts";
import { LIMITS } from "./schemas/limits.ts";
import {
  checkChainInput,
  checkReplayInput,
  inspectReceiptInput,
  verifyReceiptInput,
} from "./schemas/inputs.ts";
import {
  CAPABILITIES_TEXT,
  LIMITATIONS_TEXT,
  SERVER_METADATA,
  SERVER_NAME,
  SERVER_VERSION,
  TRUST_BOUNDARY_TEXT,
} from "./resources/texts.ts";
import { checkChain } from "./tools/check-chain.ts";
import { checkReplay } from "./tools/check-replay.ts";
import { inspectReceipt } from "./tools/inspect-receipt.ts";
import { verifyReceipt } from "./tools/verify-receipt.ts";

type ToolOutcome = {
  content: Array<{ type: "text"; text: string }>;
  structuredContent?: Record<string, unknown>;
  isError?: boolean;
};

function ok(result: unknown): ToolOutcome {
  const safe = redactSecrets(result) as Record<string, unknown>;
  return { content: [{ type: "text", text: JSON.stringify(safe) }], structuredContent: safe };
}

function fail(err: unknown): ToolOutcome {
  if (err instanceof McpServerError) {
    const body = { code: err.code, message: safeErrorMessage(LIMITS.MAX_ERROR_MESSAGE_LENGTH, err.message) };
    return { content: [{ type: "text", text: JSON.stringify(body) }], isError: true };
  }
  const body = { code: -32603, message: "internal error" };
  return { content: [{ type: "text", text: JSON.stringify(body) }], isError: true };
}

function wrap<A>(handler: (args: A) => unknown): (args: A) => ToolOutcome {
  return (args: A): ToolOutcome => {
    try {
      return ok(handler(args));
    } catch (err) {
      return fail(err);
    }
  };
}

// Exported under these names for the function-level redaction test (tests/green1-redaction.test.ts); not part of the
// package entry point (src/index.ts does not re-export them).
export { ok as redactedToolResult, wrap as wrapToolHandler };

/** #5: the plain statement attached to every verify_receipt result. */
export const VERIFY_NOT_AUTHORIZE = "Verifying is not authorizing. Only the Blackbox gate allows an action. This result allows nothing. REPLAY NOT EVALUATED: verify_receipt never checks replay state, so this result does not show the receipt was not used before.";

const READ_ONLY ={ readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false } as const;

export function createBlackboxMcpServer(): McpServer {
  const server = new McpServer({ name: SERVER_NAME, version: SERVER_VERSION });

  server.registerTool(
    "inspect_receipt",
    {
      title: "Inspect a receipt",
      description: "Parse a Blackbox COSE_Sign1 receipt and return its protected headers and sizes. No signature check.",
      inputSchema: z.object(inspectReceiptInput).strict(),
      annotations: READ_ONLY,
    },
    wrap((args) => inspectReceipt(args)),
  );
  server.registerTool(
    "verify_receipt",
    {
      title: "Verify a receipt",
      description:
        "Run the seven-axis Blackbox verifier on one receipt against a caller-supplied trust-anchor bundle. The replay axis is reported as not_evaluated.",
      inputSchema: z.object(verifyReceiptInput).strict(),
      annotations: READ_ONLY,
    },
    // ORDER GROUP 1 Stage 2 (#5, wording only): a second text item says plainly what the result is not. structuredContent and the
    // leading text item (its JSON) are unchanged.
    (args) => { const out = wrap((a: typeof args) => verifyReceipt(a))(args);
      return out.isError === true ? out : { ...out, content: [...out.content, { type: "text" as const, text: VERIFY_NOT_AUTHORIZE }] }; },
  );
  server.registerTool(
    "check_replay",
    {
      title: "Check a replay scope",
      description: "Read-only normalization of a replay scope and shape check of a nonce and counter. Records nothing.",
      inputSchema: z.object(checkReplayInput).strict(),
      annotations: READ_ONLY,
    },
    wrap((args) => checkReplay(args)),
  );
  server.registerTool(
    "check_chain",
    {
      title: "Check a receipt chain",
      description: "Sequence-mode chain verification over an ordered, bounded list of receipts.",
      inputSchema: z.object(checkChainInput).strict(),
      annotations: READ_ONLY,
    },
    wrap((args) => checkChain(args)),
  );
  // #27: evaluate_gate is held back by the Owner ruling of 25 Nov 2026 (Pacific); it returns with the signed trusted list. It is not
  // registered, so it is neither listed nor callable. Its module (tools/evaluate-gate.ts) stays in the tree, unshipped.

  const text = (uri: URL, mimeType: string, body: string) => ({ contents: [{ uri: uri.href, mimeType, text: body }] });
  server.registerResource(
    "metadata",
    "blackbox://metadata",
    { title: "Server metadata", description: "Package and posture metadata.", mimeType: "application/json" },
    (uri) => text(uri, "application/json", JSON.stringify(SERVER_METADATA, null, 2)),
  );
  server.registerResource(
    "capabilities",
    "blackbox://capabilities",
    { title: "Capabilities", description: "Tools and resources.", mimeType: "text/markdown" },
    (uri) => text(uri, "text/markdown", CAPABILITIES_TEXT),
  );
  server.registerResource(
    "trust-boundary",
    "blackbox://trust-boundary",
    { title: "Trust boundary", description: "What the server trusts and what it does not hold.", mimeType: "text/markdown" },
    (uri) => text(uri, "text/markdown", TRUST_BOUNDARY_TEXT),
  );
  server.registerResource(
    "limitations",
    "blackbox://limitations",
    { title: "Limitations", description: "Known limits.", mimeType: "text/markdown" },
    (uri) => text(uri, "text/markdown", LIMITATIONS_TEXT),
  );

  return server;
}
