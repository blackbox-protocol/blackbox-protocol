// SPDX-License-Identifier: Apache-2.0
//
// Canonical JSON used for every hash in the referee workflow.
//
// Representation (the exact bytes that are hashed): UTF-8 of JSON with object
// keys sorted by UTF-16 code unit order, no insignificant whitespace, no
// undefined, and only finite integers as numbers. Anything else is refused
// instead of silently coerced.
import { sha256 } from "@blackbox/core";

export type Json = null | boolean | number | string | ReadonlyArray<Json> | { readonly [k: string]: Json };

export class CanonicalError extends Error {}

export function canonicalJson(value: Json): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) throw new CanonicalError(`non-integer or unsafe number: ${String(value)}`);
    return String(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => canonicalJson(v as Json)).join(",")}]`;
  if (typeof value === "object") {
    const obj = value as { readonly [k: string]: Json };
    const keys = Object.keys(obj).sort();
    const parts: string[] = [];
    for (const k of keys) {
      const v = obj[k];
      if (v === undefined) throw new CanonicalError(`undefined value at key ${k}`);
      parts.push(`${JSON.stringify(k)}:${canonicalJson(v)}`);
    }
    return `{${parts.join(",")}}`;
  }
  throw new CanonicalError(`unsupported value type: ${typeof value}`);
}

export function canonicalBytes(value: Json): Uint8Array {
  return new TextEncoder().encode(canonicalJson(value));
}

export function toHex(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += b.toString(16).padStart(2, "0");
  return s;
}

export function fromHex(hex: string): Uint8Array {
  if (!/^(?:[0-9a-f]{2})*$/.test(hex)) throw new CanonicalError("not lowercase hex");
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function sha256Hex(bytes: Uint8Array): string {
  return toHex(sha256(bytes));
}

export function hashJson(value: Json): string {
  return sha256Hex(canonicalBytes(value));
}
