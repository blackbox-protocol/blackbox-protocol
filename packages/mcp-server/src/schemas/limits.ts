// SPDX-License-Identifier: Apache-2.0
//
// Hard input-size limits enforced by the Blackbox MCP server.
//
// Every value here is a defensive ceiling, NOT a contract. Callers MUST
// design within these bounds. The server REJECTS any input that exceeds
// any limit with a structured OVERSIZED_INPUT or CHAIN_LIMIT_EXCEEDED
// error. Limits are intentionally generous for normal local workflows
// and intentionally restrictive against accidental denial-of-service.

export const LIMITS = Object.freeze({
  /** Maximum byte length for a single MCP JSON-RPC request line (stdio). */
  MAX_REQUEST_BYTES: 64 * 1024,
  /** Maximum decoded byte length for a single Blackbox receipt envelope. */
  MAX_RECEIPT_BYTES: 16 * 1024,
  /** Maximum number of receipts accepted by chain / multi-receipt tools. */
  MAX_CHAIN_LENGTH: 256,
  /** Maximum length for a generic user-supplied string field. */
  MAX_STRING_LENGTH: 8 * 1024,
  /** Maximum length for a hex-encoded byte field. */
  MAX_HEX_LENGTH: 64 * 1024,
  /** Maximum length for a base64-encoded byte field. */
  MAX_BASE64_LENGTH: 96 * 1024,
  /** Maximum policy-rule count for the declarative gate adapter. */
  MAX_POLICY_AXES: 16,
  /** Maximum length for an error message returned to the MCP client. */
  MAX_ERROR_MESSAGE_LENGTH: 512,
  /** Maximum count of tool / resource arguments at top level. */
  MAX_OBJECT_KEYS: 32,
});

export type Limits = typeof LIMITS;
