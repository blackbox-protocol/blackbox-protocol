// SPDX-License-Identifier: Apache-2.0
//
// Tool: inspect_receipt
//
// Parses a Blackbox receipt envelope and returns a normalized, bounded,
// non-secret view suitable for debugging and evidence review. Wraps
// @blackbox/core's parseCoseSign1 + parseProtectedHeaders. NEVER returns
// raw signing keys; receipts contain only public bytes by construction,
// but the redactor runs anyway as a defensive output guard.

import {
  parseCoseSign1,
  parseProtectedHeaders,
  CoseSign1ParseError,
} from "@blackbox/core";
import { McpServerError, MCP_ERROR } from "../errors.ts";
import { LIMITS } from "../schemas/limits.ts";
import { redactSecrets } from "../security/redact.ts";
import {
  bytesToHex,
  decodeBytes,
  requirePlainObject,
} from "../security/validate.ts";

export interface InspectReceiptResult {
  readonly envelope: {
    readonly protectedHeadersHex: string;
    readonly protectedHeadersByteLength: number;
    readonly payloadByteLength: number;
    readonly signatureByteLength: number;
  };
  readonly protectedHeaders: Record<string, unknown>;
}

export function inspectReceipt(rawParams: unknown): InspectReceiptResult {
  const params = requirePlainObject(rawParams, "params");
  const receipt = requirePlainObject(params["receipt"], "params.receipt");
  const bytes = decodeBytes(
    receipt["encoding"],
    receipt["value"],
    "params.receipt",
    LIMITS.MAX_RECEIPT_BYTES
  );
  let envelope;
  try {
    envelope = parseCoseSign1(bytes);
  } catch (err) {
    const msg =
      err instanceof CoseSign1ParseError
        ? err.message
        : err instanceof Error
          ? err.message
          : "envelope parse failed";
    throw new McpServerError(MCP_ERROR.MALFORMED_INPUT, msg);
  }
  let headers: Record<string, unknown>;
  try {
    const parsed = parseProtectedHeaders(envelope.protectedHeaders);
    headers = normalizeProtectedHeaders(parsed);
  } catch (err) {
    const msg =
      err instanceof Error ? err.message : "protected headers parse failed";
    throw new McpServerError(MCP_ERROR.MALFORMED_INPUT, msg);
  }
  return {
    envelope: {
      protectedHeadersHex: bytesToHex(envelope.protectedHeaders),
      protectedHeadersByteLength: envelope.protectedHeaders.length,
      payloadByteLength: envelope.payload.length,
      signatureByteLength: envelope.signature.length,
    },
    protectedHeaders: redactSecrets(headers) as Record<string, unknown>,
  };
}

function normalizeProtectedHeaders(p: unknown): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const obj = p as Record<string, unknown>;
  for (const [k, v] of Object.entries(obj)) {
    if (v instanceof Uint8Array) {
      out[k] = { encoding: "hex", value: bytesToHex(v), byteLength: v.length };
    } else if (typeof v === "bigint") {
      out[k] = v.toString();
    } else {
      out[k] = v;
    }
  }
  return out;
}
