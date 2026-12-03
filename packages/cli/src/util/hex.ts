// SPDX-License-Identifier: Apache-2.0
// Hex codec for CLI I/O (key files, nonce, public-key serialization in bundle JSON).

// Hardening cap: reject hex inputs longer than this before any allocation or
// per-char scan. Sized far above the largest legitimate input the CLI hands to
// this codec (32-byte private/public keys = 64 hex chars; 16-byte nonces =
// 32 hex chars; bundle public-key hex = 64 hex chars).
export const MAX_HEX_CHARS = 8192;

export function hexToBytes(hex: string): Uint8Array {
  if (typeof hex !== "string") {
    throw new Error("hex input must be a string");
  }
  if (hex.length > MAX_HEX_CHARS) {
    throw new Error(
      `hex string exceeds maximum length of ${String(MAX_HEX_CHARS)} characters; got ${String(hex.length)}`,
    );
  }
  const clean = hex.replace(/\s+/g, "").toLowerCase();
  if (clean.length === 0) {
    throw new Error("hex string is empty");
  }
  if (clean.length > MAX_HEX_CHARS) {
    throw new Error(
      `hex string exceeds maximum length of ${String(MAX_HEX_CHARS)} characters; got ${String(clean.length)}`,
    );
  }
  if (clean.length % 2 !== 0) {
    throw new Error(`hex string has odd length: ${String(clean.length)}`);
  }
  if (!/^[0-9a-f]+$/.test(clean)) {
    throw new Error("hex string contains non-hex characters");
  }
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

export function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (const b of bytes) {
    hex += b.toString(16).padStart(2, "0");
  }
  return hex;
}
