// SPDX-License-Identifier: Apache-2.0
//
// Defensive input validation for the Blackbox MCP server.
//
// All validators here return validated, narrowed values OR throw an
// McpServerError. They are intentionally pessimistic: any deviation from
// the expected shape is rejected. They do NOT depend on any external
// library and do NOT perform any I/O.

import { McpServerError, MCP_ERROR } from "../errors.ts";
import { LIMITS } from "../schemas/limits.ts";

export function requirePlainObject(
  value: unknown,
  label: string
): Record<string, unknown> {
  if (
    value === null ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    Object.getPrototypeOf(value) !== Object.prototype
  ) {
    throw new McpServerError(
      MCP_ERROR.MALFORMED_INPUT,
      `${label} must be a plain object`
    );
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj);
  if (keys.length > LIMITS.MAX_OBJECT_KEYS) {
    throw new McpServerError(
      MCP_ERROR.OVERSIZED_INPUT,
      `${label} has too many keys (limit ${LIMITS.MAX_OBJECT_KEYS})`
    );
  }
  return obj;
}

export function requireString(
  value: unknown,
  label: string,
  maxLen: number = LIMITS.MAX_STRING_LENGTH
): string {
  if (typeof value !== "string") {
    throw new McpServerError(
      MCP_ERROR.MALFORMED_INPUT,
      `${label} must be a string`
    );
  }
  if (value.length > maxLen) {
    throw new McpServerError(
      MCP_ERROR.OVERSIZED_INPUT,
      `${label} exceeds maximum length ${maxLen}`
    );
  }
  return value;
}

export function requireOptionalString(
  value: unknown,
  label: string,
  maxLen: number = LIMITS.MAX_STRING_LENGTH
): string | undefined {
  if (value === undefined || value === null) return undefined;
  return requireString(value, label, maxLen);
}

export function requireNonNegativeInteger(value: unknown, label: string): number {
  if (
    typeof value !== "number" ||
    !Number.isFinite(value) ||
    !Number.isInteger(value) ||
    value < 0 ||
    value > Number.MAX_SAFE_INTEGER
  ) {
    throw new McpServerError(
      MCP_ERROR.MALFORMED_INPUT,
      `${label} must be a non-negative safe integer`
    );
  }
  return value;
}

export function requireBigIntDigits(value: unknown, label: string): bigint {
  if (typeof value !== "string") {
    throw new McpServerError(
      MCP_ERROR.MALFORMED_INPUT,
      `${label} must be a decimal-digit string for a bigint`
    );
  }
  if (!/^[0-9]+$/.test(value)) {
    throw new McpServerError(
      MCP_ERROR.MALFORMED_INPUT,
      `${label} must contain only decimal digits`
    );
  }
  if (value.length > 32) {
    throw new McpServerError(
      MCP_ERROR.OVERSIZED_INPUT,
      `${label} digit count exceeds limit`
    );
  }
  return BigInt(value);
}

const HEX_RE = /^[0-9a-fA-F]*$/;
const BASE64_RE = /^[A-Za-z0-9+/]*={0,2}$/;

export function decodeBytes(
  encoding: unknown,
  value: unknown,
  label: string,
  maxBytes: number
): Uint8Array {
  const enc = requireString(encoding, `${label}.encoding`, 16);
  const raw = requireString(value, `${label}.value`, LIMITS.MAX_BASE64_LENGTH);
  if (enc === "hex") {
    if (raw.length > LIMITS.MAX_HEX_LENGTH) {
      throw new McpServerError(
        MCP_ERROR.OVERSIZED_INPUT,
        `${label} hex too long`
      );
    }
    if (raw.length % 2 !== 0 || !HEX_RE.test(raw)) {
      throw new McpServerError(
        MCP_ERROR.MALFORMED_INPUT,
        `${label} is not valid hex`
      );
    }
    const out = new Uint8Array(raw.length / 2);
    for (let i = 0; i < out.length; i++) {
      const hi = raw.charCodeAt(i * 2);
      const lo = raw.charCodeAt(i * 2 + 1);
      out[i] = (hexNibble(hi) << 4) | hexNibble(lo);
    }
    if (out.length > maxBytes) {
      throw new McpServerError(
        MCP_ERROR.OVERSIZED_INPUT,
        `${label} byte length exceeds ${maxBytes}`
      );
    }
    return out;
  }
  if (enc === "base64") {
    if (raw.length > LIMITS.MAX_BASE64_LENGTH) {
      throw new McpServerError(
        MCP_ERROR.OVERSIZED_INPUT,
        `${label} base64 too long`
      );
    }
    if (!BASE64_RE.test(raw)) {
      throw new McpServerError(
        MCP_ERROR.MALFORMED_INPUT,
        `${label} is not valid base64`
      );
    }
    let decoded: Uint8Array;
    try {
      decoded = new Uint8Array(Buffer.from(raw, "base64"));
    } catch {
      throw new McpServerError(
        MCP_ERROR.MALFORMED_INPUT,
        `${label} base64 decode failed`
      );
    }
    if (decoded.length > maxBytes) {
      throw new McpServerError(
        MCP_ERROR.OVERSIZED_INPUT,
        `${label} byte length exceeds ${maxBytes}`
      );
    }
    return decoded;
  }
  throw new McpServerError(
    MCP_ERROR.MALFORMED_INPUT,
    `${label}.encoding must be 'hex' or 'base64'`
  );
}

function hexNibble(charCode: number): number {
  if (charCode >= 0x30 && charCode <= 0x39) return charCode - 0x30;
  if (charCode >= 0x41 && charCode <= 0x46) return charCode - 0x41 + 10;
  if (charCode >= 0x61 && charCode <= 0x66) return charCode - 0x61 + 10;
  throw new McpServerError(MCP_ERROR.MALFORMED_INPUT, "invalid hex nibble");
}

export function requireArray<T>(
  value: unknown,
  label: string,
  maxLen: number,
  itemValidator: (item: unknown, label: string) => T
): T[] {
  if (!Array.isArray(value)) {
    throw new McpServerError(
      MCP_ERROR.MALFORMED_INPUT,
      `${label} must be an array`
    );
  }
  if (value.length > maxLen) {
    throw new McpServerError(
      MCP_ERROR.CHAIN_LIMIT_EXCEEDED,
      `${label} length ${value.length} exceeds limit ${maxLen}`
    );
  }
  const out: T[] = [];
  for (let i = 0; i < value.length; i++) {
    out.push(itemValidator(value[i], `${label}[${i}]`));
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i++) {
    const v = bytes[i] ?? 0;
    s += (v < 16 ? "0" : "") + v.toString(16);
  }
  return s;
}
