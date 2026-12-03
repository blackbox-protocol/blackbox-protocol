// SPDX-License-Identifier: Apache-2.0
//
// Structured JSON-RPC + MCP error codes for the Blackbox MCP server.
//
// All errors returned from the server use these codes. Stack traces are
// never included in normal MCP error responses.

export const JSON_RPC_ERROR = {
  PARSE_ERROR: -32700,
  INVALID_REQUEST: -32600,
  METHOD_NOT_FOUND: -32601,
  INVALID_PARAMS: -32602,
  INTERNAL_ERROR: -32603,
} as const;

export const MCP_ERROR = {
  UNKNOWN_TOOL: -32001,
  UNKNOWN_RESOURCE: -32002,
  OVERSIZED_INPUT: -32003,
  MALFORMED_INPUT: -32004,
  POLICY_REJECTED: -32005,
  VERIFICATION_FAILED: -32006,
  CHAIN_LIMIT_EXCEEDED: -32007,
  STATEFUL_OPERATION_DISABLED: -32008,
} as const;

export type JsonRpcErrorCode =
  | (typeof JSON_RPC_ERROR)[keyof typeof JSON_RPC_ERROR]
  | (typeof MCP_ERROR)[keyof typeof MCP_ERROR];

export interface JsonRpcErrorObject {
  readonly code: JsonRpcErrorCode;
  readonly message: string;
  readonly data?: unknown;
}

export class McpServerError extends Error {
  readonly code: JsonRpcErrorCode;
  readonly data: unknown;

  constructor(code: JsonRpcErrorCode, message: string, data?: unknown) {
    super(message);
    this.name = "McpServerError";
    this.code = code;
    this.data = data;
  }

  toJsonRpcError(): JsonRpcErrorObject {
    if (this.data === undefined) {
      return { code: this.code, message: this.message };
    }
    return { code: this.code, message: this.message, data: this.data };
  }
}

export function safeErrorMessage(maxLen: number, message: unknown): string {
  const raw = typeof message === "string" ? message : "internal error";
  if (raw.length <= maxLen) return raw;
  return raw.slice(0, maxLen);
}
