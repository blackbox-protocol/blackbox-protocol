// SPDX-License-Identifier: Apache-2.0
//
// Output redaction for the Blackbox MCP server.
//
// The server NEVER echoes private-key bytes, raw signing keys, OAuth-style
// bearer tokens, passwords, or any field labelled as a likely secret. The
// redactSecrets helper walks a value tree and replaces field values whose
// keys match a known-secret pattern with a constant sentinel string.

const SECRET_KEY_PATTERN = new RegExp(
  [
    "secret",
    "password",
    "passphrase",
    "private[_-]?key",
    "secretKey",
    "session[_-]?token",
    "bearer",
    "credential",
    "api[_-]?key",
    "client[_-]?secret",
    "cookie",
  ].join("|"),
  "i"
);

export const REDACTED_SENTINEL = "[REDACTED]";

export function redactSecrets(value: unknown, depth = 0): unknown {
  if (depth > 12) return REDACTED_SENTINEL;
  if (value === null) return null;
  if (typeof value === "string") return value;
  if (typeof value === "number") return value;
  if (typeof value === "boolean") return value;
  if (typeof value === "bigint") return value.toString();
  if (value instanceof Uint8Array) {
    return { encoding: "hex", byteLength: value.length, omitted: true };
  }
  if (Array.isArray(value)) {
    return value.map((v) => redactSecrets(v, depth + 1));
  }
  if (typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (SECRET_KEY_PATTERN.test(k)) {
        out[k] = REDACTED_SENTINEL;
        continue;
      }
      out[k] = redactSecrets(v, depth + 1);
    }
    return out;
  }
  return REDACTED_SENTINEL;
}
