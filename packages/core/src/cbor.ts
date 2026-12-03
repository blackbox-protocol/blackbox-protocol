// SPDX-License-Identifier: Apache-2.0
// Deterministic CBOR encoder + decoder.
// Implements RFC 8949 §4.2.1 core deterministic encoding requirements
// plus length-first canonical map-key ordering
// (Definite-length encoding; shortest-form integer encoding;
//  canonical map key ordering (length-then-bytewise); no indefinite-length items).
//
// Scope: a minimal pure-TypeScript implementation supporting the value subset
// required by the COSE_Sign1 envelope and protected-header schema. It is NOT
// a general-purpose CBOR codec.
//
// Verifier symmetry: every code path here is deterministic and pure.
// Identical input → identical output, byte-for-byte, regardless of caller.

const MT_UINT = 0;
const MT_NEGINT = 1;
const MT_BYTES = 2;
const MT_TEXT = 3;
const MT_ARRAY = 4;
const MT_MAP = 5;
const MT_SIMPLE = 7;

const SIMPLE_FALSE = 20;
const SIMPLE_TRUE = 21;
const SIMPLE_NULL = 22;

// Maximum nested decode depth. The COSE_Sign1/Sign envelopes and the
// protected-header map used by this codebase live at depth ≤ ~5; the cap is
// orders of magnitude above any legitimate input but bounds adversarial
// deeply-nested CBOR before the JS call stack would overflow.
export const MAX_DECODE_DEPTH = 1024;

export type CborKey = number | bigint | string | Uint8Array;

export type CborValue =
  | number
  | bigint
  | string
  | Uint8Array
  | boolean
  | null
  | ReadonlyArray<CborValue>
  | ReadonlyMap<CborKey, CborValue>;

export class CborDeterministicError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CborDeterministicError";
  }
}

// -- low-level header writers -------------------------------------------------

function writeArgument(majorType: number, argument: number | bigint, out: Array<number>): void {
  const prefix = (majorType & 0x07) << 5;
  const arg = typeof argument === "bigint" ? argument : BigInt(argument);
  if (arg < 0n) {
    throw new CborDeterministicError(`Negative argument not allowed for major type ${String(majorType)}`);
  }
  if (arg < 24n) {
    out.push(prefix | Number(arg));
  } else if (arg < 0x100n) {
    out.push(prefix | 0x18);
    out.push(Number(arg));
  } else if (arg < 0x10000n) {
    out.push(prefix | 0x19);
    out.push(Number((arg >> 8n) & 0xffn));
    out.push(Number(arg & 0xffn));
  } else if (arg < 0x100000000n) {
    out.push(prefix | 0x1a);
    out.push(Number((arg >> 24n) & 0xffn));
    out.push(Number((arg >> 16n) & 0xffn));
    out.push(Number((arg >> 8n) & 0xffn));
    out.push(Number(arg & 0xffn));
  } else if (arg < 0x10000000000000000n) {
    out.push(prefix | 0x1b);
    for (let shift = 56n; shift >= 0n; shift -= 8n) {
      out.push(Number((arg >> shift) & 0xffn));
    }
  } else {
    throw new CborDeterministicError("Argument exceeds 64-bit unsigned range");
  }
}

const UTF8_ENCODER = new TextEncoder();
const UTF8_DECODER = new TextDecoder("utf-8", { fatal: true });

// -- encoder ------------------------------------------------------------------

function encodeValue(value: CborValue, out: Array<number>): void {
  if (value === null) {
    out.push((MT_SIMPLE << 5) | SIMPLE_NULL);
    return;
  }
  if (typeof value === "boolean") {
    out.push((MT_SIMPLE << 5) | (value ? SIMPLE_TRUE : SIMPLE_FALSE));
    return;
  }
  if (typeof value === "number") {
    if (!Number.isInteger(value)) {
      throw new CborDeterministicError(`Non-integer number not supported: ${String(value)}`);
    }
    if (value >= 0) {
      writeArgument(MT_UINT, value, out);
    } else {
      writeArgument(MT_NEGINT, -value - 1, out);
    }
    return;
  }
  if (typeof value === "bigint") {
    if (value >= 0n) {
      writeArgument(MT_UINT, value, out);
    } else {
      writeArgument(MT_NEGINT, -value - 1n, out);
    }
    return;
  }
  if (value instanceof Uint8Array) {
    writeArgument(MT_BYTES, value.length, out);
    for (let i = 0; i < value.length; i++) {
      const byte = value[i];
      // noUncheckedIndexedAccess: assert presence before use.
      if (byte === undefined) {
        throw new CborDeterministicError("Unexpected undefined byte in Uint8Array");
      }
      out.push(byte);
    }
    return;
  }
  if (typeof value === "string") {
    const utf8 = UTF8_ENCODER.encode(value);
    writeArgument(MT_TEXT, utf8.length, out);
    for (let i = 0; i < utf8.length; i++) {
      const byte = utf8[i];
      if (byte === undefined) {
        throw new CborDeterministicError("Unexpected undefined byte in UTF-8 encoded string");
      }
      out.push(byte);
    }
    return;
  }
  if (Array.isArray(value)) {
    writeArgument(MT_ARRAY, value.length, out);
    for (const item of value) {
      encodeValue(item, out);
    }
    return;
  }
  if (value instanceof Map) {
    encodeMap(value, out);
    return;
  }
  throw new CborDeterministicError(`Unsupported CBOR value type: ${String(typeof value)}`);
}

function encodeKeyToBytes(key: CborKey): Uint8Array {
  const buffer: Array<number> = [];
  encodeValue(key, buffer);
  return Uint8Array.from(buffer);
}

function compareBytesLengthFirst(a: Uint8Array, b: Uint8Array): number {
  // Canonical ordering: length-then-bytewise on encoded keys.
  if (a.length !== b.length) return a.length - b.length;
  for (let i = 0; i < a.length; i++) {
    const av = a[i];
    const bv = b[i];
    if (av === undefined || bv === undefined) {
      throw new CborDeterministicError("Unexpected undefined byte during key comparison");
    }
    if (av !== bv) return av - bv;
  }
  return 0;
}

function encodeMap(value: ReadonlyMap<CborKey, CborValue>, out: Array<number>): void {
  const entries: Array<{ readonly keyBytes: Uint8Array; readonly valueBytes: Uint8Array }> = [];
  for (const [k, v] of value) {
    const keyBytes = encodeKeyToBytes(k);
    const valueBuffer: Array<number> = [];
    encodeValue(v, valueBuffer);
    entries.push({ keyBytes, valueBytes: Uint8Array.from(valueBuffer) });
  }
  // Verify uniqueness BEFORE sorting (RFC 8949 §4.2.1: duplicate keys forbidden).
  for (let i = 0; i < entries.length; i++) {
    for (let j = i + 1; j < entries.length; j++) {
      const a = entries[i];
      const b = entries[j];
      if (a !== undefined && b !== undefined && compareBytesLengthFirst(a.keyBytes, b.keyBytes) === 0) {
        throw new CborDeterministicError("Duplicate map key forbidden in deterministic CBOR");
      }
    }
  }
  entries.sort((a, b) => compareBytesLengthFirst(a.keyBytes, b.keyBytes));
  writeArgument(MT_MAP, entries.length, out);
  for (const entry of entries) {
    for (let i = 0; i < entry.keyBytes.length; i++) {
      const byte = entry.keyBytes[i];
      if (byte === undefined) throw new CborDeterministicError("undefined byte in key");
      out.push(byte);
    }
    for (let i = 0; i < entry.valueBytes.length; i++) {
      const byte = entry.valueBytes[i];
      if (byte === undefined) throw new CborDeterministicError("undefined byte in value");
      out.push(byte);
    }
  }
}

export function encodeDeterministic(value: CborValue): Uint8Array {
  const buffer: Array<number> = [];
  encodeValue(value, buffer);
  return Uint8Array.from(buffer);
}

// -- decoder ------------------------------------------------------------------

interface DecodeFrame {
  readonly value: CborValue;
  readonly nextOffset: number;
}

function readArgument(
  bytes: Uint8Array,
  offset: number,
  ai: number,
): { readonly argument: bigint; readonly nextOffset: number } {
  if (ai < 24) {
    return { argument: BigInt(ai), nextOffset: offset };
  }
  if (ai === 24) {
    if (offset >= bytes.length) throw new CborDeterministicError("Truncated 1-byte argument");
    const v = bytes[offset];
    if (v === undefined) throw new CborDeterministicError("Truncated 1-byte argument");
    if (v < 24) throw new CborDeterministicError("Non-shortest-form 1-byte argument");
    return { argument: BigInt(v), nextOffset: offset + 1 };
  }
  if (ai === 25) {
    if (offset + 2 > bytes.length) throw new CborDeterministicError("Truncated 2-byte argument");
    const a = bytes[offset];
    const b = bytes[offset + 1];
    if (a === undefined || b === undefined) throw new CborDeterministicError("Truncated 2-byte argument");
    const v = (a << 8) | b;
    if (v < 0x100) throw new CborDeterministicError("Non-shortest-form 2-byte argument");
    return { argument: BigInt(v), nextOffset: offset + 2 };
  }
  if (ai === 26) {
    if (offset + 4 > bytes.length) throw new CborDeterministicError("Truncated 4-byte argument");
    let v = 0n;
    for (let i = 0; i < 4; i++) {
      const byte = bytes[offset + i];
      if (byte === undefined) throw new CborDeterministicError("Truncated 4-byte argument");
      v = (v << 8n) | BigInt(byte);
    }
    if (v < 0x10000n) throw new CborDeterministicError("Non-shortest-form 4-byte argument");
    return { argument: v, nextOffset: offset + 4 };
  }
  if (ai === 27) {
    if (offset + 8 > bytes.length) throw new CborDeterministicError("Truncated 8-byte argument");
    let v = 0n;
    for (let i = 0; i < 8; i++) {
      const byte = bytes[offset + i];
      if (byte === undefined) throw new CborDeterministicError("Truncated 8-byte argument");
      v = (v << 8n) | BigInt(byte);
    }
    if (v < 0x100000000n) throw new CborDeterministicError("Non-shortest-form 8-byte argument");
    return { argument: v, nextOffset: offset + 8 };
  }
  if (ai >= 28 && ai <= 30) {
    throw new CborDeterministicError(`Reserved additional info ${String(ai)} not allowed`);
  }
  if (ai === 31) {
    throw new CborDeterministicError("Indefinite-length items forbidden by deterministic encoding");
  }
  throw new CborDeterministicError(`Unknown additional info ${String(ai)}`);
}

function bigintToNumberIfSafe(v: bigint): number | bigint {
  if (v <= BigInt(Number.MAX_SAFE_INTEGER) && v >= BigInt(Number.MIN_SAFE_INTEGER)) {
    return Number(v);
  }
  return v;
}

function decodeFrame(bytes: Uint8Array, offset: number, depth: number): DecodeFrame {
  if (depth > MAX_DECODE_DEPTH) {
    throw new CborDeterministicError(
      `CBOR decode depth exceeded maximum of ${String(MAX_DECODE_DEPTH)}`,
    );
  }
  if (offset >= bytes.length) throw new CborDeterministicError("Truncated input");
  const initial = bytes[offset];
  if (initial === undefined) throw new CborDeterministicError("Truncated initial byte");
  const majorType = (initial >> 5) & 0x07;
  const ai = initial & 0x1f;
  const argRead = readArgument(bytes, offset + 1, ai);
  const arg = argRead.argument;
  const argEnd = argRead.nextOffset;

  switch (majorType) {
    case MT_UINT: {
      return { value: bigintToNumberIfSafe(arg), nextOffset: argEnd };
    }
    case MT_NEGINT: {
      const v = -1n - arg;
      return { value: bigintToNumberIfSafe(v), nextOffset: argEnd };
    }
    case MT_BYTES: {
      const length = Number(arg);
      if (argEnd + length > bytes.length) throw new CborDeterministicError("Truncated byte string");
      const sliced = bytes.slice(argEnd, argEnd + length);
      return { value: sliced, nextOffset: argEnd + length };
    }
    case MT_TEXT: {
      const length = Number(arg);
      if (argEnd + length > bytes.length) throw new CborDeterministicError("Truncated text string");
      const sliced = bytes.slice(argEnd, argEnd + length);
      let str: string;
      try {
        str = UTF8_DECODER.decode(sliced);
      } catch {
        // TextDecoder({ fatal: true }) throws a raw TypeError on invalid UTF-8;
        // surface it as the structured decode error instead (R repair B.2).
        throw new CborDeterministicError("Text string is not valid UTF-8");
      }
      return { value: str, nextOffset: argEnd + length };
    }
    case MT_ARRAY: {
      const count = Number(arg);
      const items: Array<CborValue> = [];
      let cur = argEnd;
      for (let i = 0; i < count; i++) {
        const frame = decodeFrame(bytes, cur, depth + 1);
        items.push(frame.value);
        cur = frame.nextOffset;
      }
      return { value: items, nextOffset: cur };
    }
    case MT_MAP: {
      const count = Number(arg);
      const entries: Array<{ readonly key: CborKey; readonly value: CborValue; readonly keyBytes: Uint8Array }> = [];
      let cur = argEnd;
      for (let i = 0; i < count; i++) {
        const keyStart = cur;
        const keyFrame = decodeFrame(bytes, cur, depth + 1);
        if (!isCborKey(keyFrame.value)) {
          throw new CborDeterministicError("Unsupported key type in CBOR map");
        }
        cur = keyFrame.nextOffset;
        const keyBytes = bytes.slice(keyStart, cur);
        const valueFrame = decodeFrame(bytes, cur, depth + 1);
        cur = valueFrame.nextOffset;
        entries.push({ key: keyFrame.value, value: valueFrame.value, keyBytes });
      }
      // Enforce deterministic input: keys must already be in canonical order.
      for (let i = 1; i < entries.length; i++) {
        const prev = entries[i - 1];
        const curEntry = entries[i];
        if (prev !== undefined && curEntry !== undefined) {
          const cmp = compareBytesLengthFirst(prev.keyBytes, curEntry.keyBytes);
          if (cmp >= 0) {
            throw new CborDeterministicError(
              "Map keys not in canonical (length-then-bytewise) order — input is not deterministic",
            );
          }
        }
      }
      const map = new Map<CborKey, CborValue>();
      for (const entry of entries) {
        map.set(entry.key, entry.value);
      }
      return { value: map, nextOffset: cur };
    }
    case 6: {
      throw new CborDeterministicError("Tagged items not supported in this deterministic profile");
    }
    case MT_SIMPLE: {
      if (ai === SIMPLE_FALSE) return { value: false, nextOffset: argEnd };
      if (ai === SIMPLE_TRUE) return { value: true, nextOffset: argEnd };
      if (ai === SIMPLE_NULL) return { value: null, nextOffset: argEnd };
      throw new CborDeterministicError(`Simple value ${String(ai)} not supported`);
    }
    default:
      throw new CborDeterministicError(`Unknown major type ${String(majorType)}`);
  }
}

function isCborKey(value: CborValue): value is CborKey {
  return (
    typeof value === "number" ||
    typeof value === "bigint" ||
    typeof value === "string" ||
    value instanceof Uint8Array
  );
}

export function decode(bytes: Uint8Array): CborValue {
  if (!(bytes instanceof Uint8Array)) {
    throw new CborDeterministicError("CBOR decode input must be a Uint8Array");
  }
  try {
    const frame = decodeFrame(bytes, 0, 0);
    if (frame.nextOffset !== bytes.length) {
      throw new CborDeterministicError("Trailing bytes after CBOR item");
    }
    return frame.value;
  } catch (e) {
    // One error class for callers: platform type/range faults (for example a
    // stack-depth RangeError) become the decoder's own structured error.
    // Other errors propagate unchanged (R repair B.2; compare Round 4 patch).
    if (e instanceof CborDeterministicError) throw e;
    if (e instanceof TypeError || e instanceof RangeError) {
      throw new CborDeterministicError(`Malformed CBOR input: ${e.message}`);
    }
    throw e;
  }
}
