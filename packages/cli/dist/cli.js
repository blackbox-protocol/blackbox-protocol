#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0

// src/commands/cosign.ts
import { writeFileSync } from "node:fs";

// ../core/src/types.ts
function serializeKeyId(keyId) {
  return `${keyId.issuerId}:${String(keyId.keyVersion)}`;
}

// ../core/src/version-range.ts
var VERSION_MAX = 9007199254740991;
function isVersionInRange(v) {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
}
function show(v) {
  if (typeof v === "bigint") return `${v.toString()} (bigint)`;
  if (typeof v === "number") return Object.is(v, -0) ? "-0" : String(v);
  return `${typeof v} ${String(v)}`;
}
function versionRangeProblem(field, v) {
  if (typeof v === "bigint" ? v >= 0n && v <= BigInt(VERSION_MAX) : isVersionInRange(v)) return null;
  return `${field} must be non-negative integer: ${field} must be a non-negative integer no greater than ${String(VERSION_MAX)} (Number.MAX_SAFE_INTEGER); got ${show(v)}`;
}
function requireVersion(field, v, ErrorClass) {
  const problem = versionRangeProblem(field, v);
  if (problem !== null) throw new ErrorClass(problem);
  return Number(v);
}

// ../core/src/cbor.ts
var MT_UINT = 0;
var MT_NEGINT = 1;
var MT_BYTES = 2;
var MT_TEXT = 3;
var MT_ARRAY = 4;
var MT_MAP = 5;
var MT_SIMPLE = 7;
var SIMPLE_FALSE = 20;
var SIMPLE_TRUE = 21;
var SIMPLE_NULL = 22;
var MAX_DECODE_DEPTH = 1024;
var CborDeterministicError = class extends Error {
  constructor(message) {
    super(message);
    this.name = "CborDeterministicError";
  }
};
function writeArgument(majorType, argument, out) {
  const prefix = (majorType & 7) << 5;
  const arg = typeof argument === "bigint" ? argument : BigInt(argument);
  if (arg < 0n) {
    throw new CborDeterministicError(`Negative argument not allowed for major type ${String(majorType)}`);
  }
  if (arg < 24n) {
    out.push(prefix | Number(arg));
  } else if (arg < 0x100n) {
    out.push(prefix | 24);
    out.push(Number(arg));
  } else if (arg < 0x10000n) {
    out.push(prefix | 25);
    out.push(Number(arg >> 8n & 0xffn));
    out.push(Number(arg & 0xffn));
  } else if (arg < 0x100000000n) {
    out.push(prefix | 26);
    out.push(Number(arg >> 24n & 0xffn));
    out.push(Number(arg >> 16n & 0xffn));
    out.push(Number(arg >> 8n & 0xffn));
    out.push(Number(arg & 0xffn));
  } else if (arg < 0x10000000000000000n) {
    out.push(prefix | 27);
    for (let shift = 56n; shift >= 0n; shift -= 8n) {
      out.push(Number(arg >> shift & 0xffn));
    }
  } else {
    throw new CborDeterministicError("Argument exceeds 64-bit unsigned range");
  }
}
var UTF8_ENCODER = new TextEncoder();
var UTF8_DECODER = new TextDecoder("utf-8", { fatal: true });
function encodeValue(value, out) {
  if (value === null) {
    out.push(MT_SIMPLE << 5 | SIMPLE_NULL);
    return;
  }
  if (typeof value === "boolean") {
    out.push(MT_SIMPLE << 5 | (value ? SIMPLE_TRUE : SIMPLE_FALSE));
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
      if (byte === void 0) {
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
      if (byte === void 0) {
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
function encodeKeyToBytes(key) {
  const buffer = [];
  encodeValue(key, buffer);
  return Uint8Array.from(buffer);
}
function compareBytesLengthFirst(a, b) {
  if (a.length !== b.length) return a.length - b.length;
  for (let i = 0; i < a.length; i++) {
    const av = a[i];
    const bv = b[i];
    if (av === void 0 || bv === void 0) {
      throw new CborDeterministicError("Unexpected undefined byte during key comparison");
    }
    if (av !== bv) return av - bv;
  }
  return 0;
}
function encodeMap(value, out) {
  const entries = [];
  for (const [k, v] of value) {
    const keyBytes = encodeKeyToBytes(k);
    const valueBuffer = [];
    encodeValue(v, valueBuffer);
    entries.push({ keyBytes, valueBytes: Uint8Array.from(valueBuffer) });
  }
  for (let i = 0; i < entries.length; i++) {
    for (let j = i + 1; j < entries.length; j++) {
      const a = entries[i];
      const b = entries[j];
      if (a !== void 0 && b !== void 0 && compareBytesLengthFirst(a.keyBytes, b.keyBytes) === 0) {
        throw new CborDeterministicError("Duplicate map key forbidden in deterministic CBOR");
      }
    }
  }
  entries.sort((a, b) => compareBytesLengthFirst(a.keyBytes, b.keyBytes));
  writeArgument(MT_MAP, entries.length, out);
  for (const entry of entries) {
    for (let i = 0; i < entry.keyBytes.length; i++) {
      const byte = entry.keyBytes[i];
      if (byte === void 0) throw new CborDeterministicError("undefined byte in key");
      out.push(byte);
    }
    for (let i = 0; i < entry.valueBytes.length; i++) {
      const byte = entry.valueBytes[i];
      if (byte === void 0) throw new CborDeterministicError("undefined byte in value");
      out.push(byte);
    }
  }
}
function encodeDeterministic(value) {
  const buffer = [];
  encodeValue(value, buffer);
  return Uint8Array.from(buffer);
}
function readArgument(bytes2, offset, ai) {
  if (ai < 24) {
    return { argument: BigInt(ai), nextOffset: offset };
  }
  if (ai === 24) {
    if (offset >= bytes2.length) throw new CborDeterministicError("Truncated 1-byte argument");
    const v = bytes2[offset];
    if (v === void 0) throw new CborDeterministicError("Truncated 1-byte argument");
    if (v < 24) throw new CborDeterministicError("Non-shortest-form 1-byte argument");
    return { argument: BigInt(v), nextOffset: offset + 1 };
  }
  if (ai === 25) {
    if (offset + 2 > bytes2.length) throw new CborDeterministicError("Truncated 2-byte argument");
    const a = bytes2[offset];
    const b = bytes2[offset + 1];
    if (a === void 0 || b === void 0) throw new CborDeterministicError("Truncated 2-byte argument");
    const v = a << 8 | b;
    if (v < 256) throw new CborDeterministicError("Non-shortest-form 2-byte argument");
    return { argument: BigInt(v), nextOffset: offset + 2 };
  }
  if (ai === 26) {
    if (offset + 4 > bytes2.length) throw new CborDeterministicError("Truncated 4-byte argument");
    let v = 0n;
    for (let i = 0; i < 4; i++) {
      const byte = bytes2[offset + i];
      if (byte === void 0) throw new CborDeterministicError("Truncated 4-byte argument");
      v = v << 8n | BigInt(byte);
    }
    if (v < 0x10000n) throw new CborDeterministicError("Non-shortest-form 4-byte argument");
    return { argument: v, nextOffset: offset + 4 };
  }
  if (ai === 27) {
    if (offset + 8 > bytes2.length) throw new CborDeterministicError("Truncated 8-byte argument");
    let v = 0n;
    for (let i = 0; i < 8; i++) {
      const byte = bytes2[offset + i];
      if (byte === void 0) throw new CborDeterministicError("Truncated 8-byte argument");
      v = v << 8n | BigInt(byte);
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
function bigintToNumberIfSafe(v) {
  if (v <= BigInt(Number.MAX_SAFE_INTEGER) && v >= BigInt(Number.MIN_SAFE_INTEGER)) {
    return Number(v);
  }
  return v;
}
function decodeFrame(bytes2, offset, depth) {
  if (depth > MAX_DECODE_DEPTH) {
    throw new CborDeterministicError(
      `CBOR decode depth exceeded maximum of ${String(MAX_DECODE_DEPTH)}`
    );
  }
  if (offset >= bytes2.length) throw new CborDeterministicError("Truncated input");
  const initial = bytes2[offset];
  if (initial === void 0) throw new CborDeterministicError("Truncated initial byte");
  const majorType = initial >> 5 & 7;
  const ai = initial & 31;
  const argRead = readArgument(bytes2, offset + 1, ai);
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
      if (argEnd + length > bytes2.length) throw new CborDeterministicError("Truncated byte string");
      const sliced = bytes2.slice(argEnd, argEnd + length);
      return { value: sliced, nextOffset: argEnd + length };
    }
    case MT_TEXT: {
      const length = Number(arg);
      if (argEnd + length > bytes2.length) throw new CborDeterministicError("Truncated text string");
      const sliced = bytes2.slice(argEnd, argEnd + length);
      let str2;
      try {
        str2 = UTF8_DECODER.decode(sliced);
      } catch {
        throw new CborDeterministicError("Text string is not valid UTF-8");
      }
      return { value: str2, nextOffset: argEnd + length };
    }
    case MT_ARRAY: {
      const count = Number(arg);
      const items = [];
      let cur = argEnd;
      for (let i = 0; i < count; i++) {
        const frame = decodeFrame(bytes2, cur, depth + 1);
        items.push(frame.value);
        cur = frame.nextOffset;
      }
      return { value: items, nextOffset: cur };
    }
    case MT_MAP: {
      const count = Number(arg);
      const entries = [];
      let cur = argEnd;
      for (let i = 0; i < count; i++) {
        const keyStart = cur;
        const keyFrame = decodeFrame(bytes2, cur, depth + 1);
        if (!isCborKey(keyFrame.value)) {
          throw new CborDeterministicError("Unsupported key type in CBOR map");
        }
        cur = keyFrame.nextOffset;
        const keyBytes = bytes2.slice(keyStart, cur);
        const valueFrame = decodeFrame(bytes2, cur, depth + 1);
        cur = valueFrame.nextOffset;
        entries.push({ key: keyFrame.value, value: valueFrame.value, keyBytes });
      }
      for (let i = 1; i < entries.length; i++) {
        const prev = entries[i - 1];
        const curEntry = entries[i];
        if (prev !== void 0 && curEntry !== void 0) {
          const cmp = compareBytesLengthFirst(prev.keyBytes, curEntry.keyBytes);
          if (cmp >= 0) {
            throw new CborDeterministicError(
              "Map keys not in canonical (length-then-bytewise) order \u2014 input is not deterministic"
            );
          }
        }
      }
      const map = /* @__PURE__ */ new Map();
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
function isCborKey(value) {
  return typeof value === "number" || typeof value === "bigint" || typeof value === "string" || value instanceof Uint8Array;
}
function decode(bytes2) {
  if (!(bytes2 instanceof Uint8Array)) {
    throw new CborDeterministicError("CBOR decode input must be a Uint8Array");
  }
  try {
    const frame = decodeFrame(bytes2, 0, 0);
    if (frame.nextOffset !== bytes2.length) {
      throw new CborDeterministicError("Trailing bytes after CBOR item");
    }
    return frame.value;
  } catch (e) {
    if (e instanceof CborDeterministicError) throw e;
    if (e instanceof TypeError || e instanceof RangeError) {
      throw new CborDeterministicError(`Malformed CBOR input: ${e.message}`);
    }
    throw e;
  }
}

// ../core/src/cose.ts
var CoseSign1ParseError = class extends Error {
  constructor(message) {
    super(message);
    this.name = "CoseSign1ParseError";
  }
};
var IssuanceError = class extends Error {
  constructor(message) {
    super(message);
    this.name = "IssuanceError";
  }
};
var ALG_LABEL = 1;
var EDDSA_ALG = -8;
var ES256_ALG = -7;
var ESP256_ALG = -9;
var RECEIPT_ALGS = [EDDSA_ALG, ES256_ALG, ESP256_ALG];
function isEcdsaP256Alg(alg) {
  return alg === ES256_ALG || alg === ESP256_ALG;
}
var ML_DSA_44_ALG = -48;
var ML_DSA_65_ALG = -49;
var ML_DSA_87_ALG = -50;
var ML_DSA_SIZES = /* @__PURE__ */ new Map([
  [ML_DSA_44_ALG, { name: "ML-DSA-44", publicKey: 1312, signature: 2420 }],
  [ML_DSA_65_ALG, { name: "ML-DSA-65", publicKey: 1952, signature: 3309 }],
  [ML_DSA_87_ALG, { name: "ML-DSA-87", publicKey: 2592, signature: 4627 }]
]);
function isMlDsaAlg(alg) {
  return ML_DSA_SIZES.has(alg);
}
var SINGLE_SIGNER_RECEIPT_ALGS = [EDDSA_ALG, ES256_ALG, ESP256_ALG, ML_DSA_44_ALG, ML_DSA_65_ALG, ML_DSA_87_ALG];
function signatureLengthForAlg(alg) {
  return ML_DSA_SIZES.get(alg)?.signature ?? 64;
}
function peekAlg(protectedBytes) {
  try {
    const m = decode(protectedBytes);
    if (!(m instanceof Map)) return null;
    const a = m.get(ALG_LABEL);
    return typeof a === "number" && Number.isInteger(a) ? a : null;
  } catch {
    return null;
  }
}
var LABEL_ISSUER_ID = "issuer_id";
var LABEL_KEY_VERSION = "key_version";
var LABEL_NONCE = "nonce";
var LABEL_COUNTER = "counter";
var LABEL_TIMESTAMP = "timestamp";
var LABEL_BUNDLE_VERSION = "bundle_version";
var LABEL_STREAM_ID = "stream_id";
var LABEL_RECEIPT_KIND = "receipt_kind";
var LABEL_PREV_HASH = "prev_hash";
var PREV_HASH_BYTE_LENGTH = 32;
function readMap(value, context) {
  if (!(value instanceof Map)) {
    throw new CoseSign1ParseError(`${context}: expected CBOR map`);
  }
  return value;
}
function readBytes(value, context) {
  if (!(value instanceof Uint8Array)) {
    throw new CoseSign1ParseError(`${context}: expected byte string`);
  }
  return value;
}
function readText(value, context) {
  if (typeof value !== "string") {
    throw new CoseSign1ParseError(`${context}: expected text string`);
  }
  return value;
}
function readUint(value, context) {
  if (typeof value === "number") {
    if (!Number.isInteger(value) || value < 0) {
      throw new CoseSign1ParseError(`${context}: expected non-negative integer`);
    }
    return BigInt(value);
  }
  if (typeof value === "bigint") {
    if (value < 0n) {
      throw new CoseSign1ParseError(`${context}: expected non-negative integer`);
    }
    return value;
  }
  throw new CoseSign1ParseError(`${context}: expected integer`);
}
function readKeyVersion(value, context, ErrorClass) {
  if (typeof value === "number" || typeof value === "bigint") return requireVersion(context, value, ErrorClass);
  throw new ErrorClass(`${context}: expected integer`);
}
function readInt(value, context) {
  if (typeof value === "number" && Number.isInteger(value)) return value;
  if (typeof value === "bigint") {
    if (value > BigInt(Number.MAX_SAFE_INTEGER) || value < BigInt(Number.MIN_SAFE_INTEGER)) {
      throw new CoseSign1ParseError(`${context}: integer out of safe range`);
    }
    return Number(value);
  }
  throw new CoseSign1ParseError(`${context}: expected integer`);
}
var BODY_PROTECTED_LABELS = /* @__PURE__ */ new Set([
  ALG_LABEL,
  LABEL_ISSUER_ID,
  LABEL_KEY_VERSION,
  LABEL_NONCE,
  LABEL_COUNTER,
  LABEL_TIMESTAMP,
  LABEL_BUNDLE_VERSION,
  LABEL_STREAM_ID,
  LABEL_RECEIPT_KIND,
  LABEL_PREV_HASH
]);
var SIGNER_PROTECTED_LABELS = /* @__PURE__ */ new Set([ALG_LABEL, LABEL_ISSUER_ID, LABEL_KEY_VERSION]);
function rejectUnknownLabels(map, allowed, what, ErrorClass) {
  for (const k of map.keys()) {
    if (!allowed.has(k)) {
      throw new ErrorClass(`unknown ${what} label ${typeof k === "string" ? k : String(k)} (closed schema per SCHEMA.cddl)`);
    }
  }
}
function parseProtectedHeaders(protectedBytes) {
  let decoded;
  try {
    decoded = decode(protectedBytes);
  } catch (err2) {
    const reason = err2 instanceof Error ? err2.message : String(err2);
    throw new CoseSign1ParseError(`protected headers CBOR decode failed: ${reason}`);
  }
  const map = readMap(decoded, "protected headers");
  rejectUnknownLabels(map, BODY_PROTECTED_LABELS, "protected-header", CoseSign1ParseError);
  const alg = readInt(map.get(ALG_LABEL), "alg label");
  if (!SINGLE_SIGNER_RECEIPT_ALGS.includes(alg)) {
    throw new CoseSign1ParseError(
      `unsupported alg ${String(alg)} \u2014 the substrate binds EdDSA (-8), ES256 (-7) and ESP256 (-9) only, plus ML-DSA-44/65/87 (-48/-49/-50) on single-signer receipts`
    );
  }
  const issuerId = readText(map.get(LABEL_ISSUER_ID), "issuer_id");
  const keyVersion = readKeyVersion(map.get(LABEL_KEY_VERSION), "key_version", CoseSign1ParseError);
  const nonce = readBytes(map.get(LABEL_NONCE), "nonce");
  if (nonce.length !== 16) {
    throw new CoseSign1ParseError(`nonce must be 16 bytes, got ${String(nonce.length)}`);
  }
  const counter = readUint(map.get(LABEL_COUNTER), "counter");
  const timestamp = readText(map.get(LABEL_TIMESTAMP), "timestamp");
  const bundleVersion = readKeyVersion(map.get(LABEL_BUNDLE_VERSION), "bundle_version", CoseSign1ParseError);
  const streamIdRaw = map.get(LABEL_STREAM_ID);
  const streamId = streamIdRaw === void 0 ? void 0 : readText(streamIdRaw, "stream_id");
  if (streamId !== void 0 && streamId.trim().length === 0) {
    throw new CoseSign1ParseError("stream_id must be a non-empty text string that is not whitespace-only when present");
  }
  const receiptKindRaw = map.get(LABEL_RECEIPT_KIND);
  const receiptKind = receiptKindRaw === void 0 ? void 0 : readText(receiptKindRaw, "receipt_kind");
  if (receiptKind !== void 0 && receiptKind.length === 0) {
    throw new CoseSign1ParseError("receipt_kind must be a non-empty text string when present");
  }
  const hasPrevHash = map.has(LABEL_PREV_HASH);
  let prevHash;
  if (!hasPrevHash) {
    prevHash = void 0;
  } else {
    const raw = map.get(LABEL_PREV_HASH);
    if (raw === null) {
      prevHash = null;
    } else if (raw instanceof Uint8Array) {
      if (raw.length !== PREV_HASH_BYTE_LENGTH) {
        throw new CoseSign1ParseError(
          `prev_hash must be ${String(PREV_HASH_BYTE_LENGTH)} bytes when present as a byte string; got ${String(raw.length)}`
        );
      }
      prevHash = raw;
    } else {
      throw new CoseSign1ParseError("prev_hash must be a byte string or CBOR null");
    }
  }
  return {
    alg,
    issuerId,
    keyVersion,
    nonce,
    counter,
    timestamp,
    bundleVersion,
    streamId,
    receiptKind,
    prevHash
  };
}
function buildProtectedHeadersBytes(headers) {
  if (typeof headers.streamId !== "string") {
    throw new IssuanceError("stream_id is required on every new receipt (S8-28); the builder that can emit a legacy shape is internal");
  }
  return buildProtectedHeadersBytesPermissive(headers);
}
function buildProtectedHeadersBytesPermissive(headers) {
  if (!SINGLE_SIGNER_RECEIPT_ALGS.includes(headers.alg)) {
    throw new CoseSign1ParseError(`only EdDSA (${String(EDDSA_ALG)}), ES256 (${String(ES256_ALG)}) and ESP256 (${String(ESP256_ALG)}) supported, plus ML-DSA-44/65/87 (-48/-49/-50) on single-signer receipts; got ${String(headers.alg)}`);
  }
  if (headers.nonce.length !== 16) {
    throw new CoseSign1ParseError(`nonce must be exactly 16 bytes`);
  }
  requireVersion("key_version", headers.keyVersion, CoseSign1ParseError);
  requireVersion("bundle_version", headers.bundleVersion, CoseSign1ParseError);
  const map = /* @__PURE__ */ new Map();
  map.set(ALG_LABEL, headers.alg);
  map.set(LABEL_ISSUER_ID, headers.issuerId);
  map.set(LABEL_KEY_VERSION, headers.keyVersion);
  map.set(LABEL_NONCE, headers.nonce);
  map.set(LABEL_COUNTER, headers.counter);
  map.set(LABEL_TIMESTAMP, headers.timestamp);
  map.set(LABEL_BUNDLE_VERSION, headers.bundleVersion);
  if (headers.streamId !== void 0) {
    if (headers.streamId.trim().length === 0) {
      throw new CoseSign1ParseError("stream_id must be a non-empty text string that is not whitespace-only when present");
    }
    map.set(LABEL_STREAM_ID, headers.streamId);
  }
  if (headers.receiptKind !== void 0) {
    if (headers.receiptKind.length === 0) {
      throw new CoseSign1ParseError("receipt_kind must be a non-empty text string when present");
    }
    map.set(LABEL_RECEIPT_KIND, headers.receiptKind);
  }
  if (headers.prevHash !== void 0) {
    if (headers.prevHash === null) {
      map.set(LABEL_PREV_HASH, null);
    } else {
      if (headers.prevHash.length !== PREV_HASH_BYTE_LENGTH) {
        throw new CoseSign1ParseError(
          `prev_hash must be ${String(PREV_HASH_BYTE_LENGTH)} bytes when supplied as a byte string; got ${String(headers.prevHash.length)}`
        );
      }
      map.set(LABEL_PREV_HASH, headers.prevHash);
    }
  }
  return encodeDeterministic(map);
}
var COSE_SIGN1_TAG18_HEAD = 210;
function parseCoseSign1(bytes2, options) {
  const policy = options?.tagPolicy ?? "untagged-only";
  const tagged = bytes2.length > 0 && bytes2[0] === COSE_SIGN1_TAG18_HEAD;
  if (tagged && policy === "untagged-only") {
    throw new CoseSign1ParseError("COSE_Sign1 tag 18 present but this context requires an untagged envelope");
  }
  if (!tagged && policy === "tagged-only") {
    throw new CoseSign1ParseError("COSE_Sign1 tag 18 required in this context");
  }
  const body = tagged ? bytes2.subarray(1) : bytes2;
  let decoded;
  try {
    decoded = decode(body);
  } catch (err2) {
    const reason = err2 instanceof Error ? err2.message : String(err2);
    throw new CoseSign1ParseError(`envelope CBOR decode failed: ${reason}`);
  }
  if (!Array.isArray(decoded) || decoded.length !== 4) {
    throw new CoseSign1ParseError("envelope must be a CBOR array of exactly 4 elements [protected, unprotected, payload, signature]");
  }
  const protectedBytes = readBytes(decoded[0], "envelope[0] protected");
  const unprotected = decoded[1];
  if (!(unprotected instanceof Map)) {
    throw new CoseSign1ParseError("envelope[1] unprotected must be a CBOR map");
  }
  if (unprotected.size > 0) {
    throw new CoseSign1ParseError("the substrate binds an empty unprotected map; non-empty unprotected forbidden");
  }
  const payload = readBytes(decoded[2], "envelope[2] payload");
  const signature = readBytes(decoded[3], "envelope[3] signature");
  const sigAlg = peekAlg(protectedBytes);
  if (sigAlg !== null && isMlDsaAlg(sigAlg)) {
    const want = signatureLengthForAlg(sigAlg);
    if (signature.length !== want) {
      throw new CoseSign1ParseError(`signature must be ${String(want)} bytes (${ML_DSA_SIZES.get(sigAlg).name}); got ${String(signature.length)}`);
    }
  } else if (signature.length !== 64) {
    throw new CoseSign1ParseError(`signature must be 64 bytes (Ed25519); got ${String(signature.length)}`);
  }
  const unprotectedMap = /* @__PURE__ */ new Map();
  return {
    protectedHeaders: protectedBytes,
    unprotectedHeaders: unprotectedMap,
    payload,
    signature
  };
}
function buildCoseSign1(protectedBytes, payload, signature, options) {
  const sigAlg = peekAlg(protectedBytes);
  const want = sigAlg !== null && isMlDsaAlg(sigAlg) ? signatureLengthForAlg(sigAlg) : 64;
  if (signature.length !== want) {
    throw new CoseSign1ParseError(`signature must be ${String(want)} bytes; got ${String(signature.length)}`);
  }
  const array = [protectedBytes, /* @__PURE__ */ new Map(), payload, signature];
  const encoded = encodeDeterministic(array);
  if (options?.emitTag18 !== true) return encoded;
  const tagged = new Uint8Array(encoded.length + 1);
  tagged[0] = COSE_SIGN1_TAG18_HEAD;
  tagged.set(encoded, 1);
  return tagged;
}
var SIG_STRUCTURE_CONTEXT = "Signature1";
function buildSigStructure(protectedBytes, payload) {
  const sigStructure = [
    SIG_STRUCTURE_CONTEXT,
    protectedBytes,
    new Uint8Array(0),
    payload
  ];
  return encodeDeterministic(sigStructure);
}
var SIG_STRUCTURE_CONTEXT_MULTI = "Signature";
var CoseSignParseError = class extends Error {
  constructor(message) {
    super(message);
    this.name = "CoseSignParseError";
  }
};
function buildSignerProtectedHeadersBytes(h) {
  if (!RECEIPT_ALGS.includes(h.alg)) {
    throw new CoseSignParseError(
      `only EdDSA (${String(EDDSA_ALG)}), ES256 (${String(ES256_ALG)}) and ESP256 (${String(ESP256_ALG)}) supported in sign_protected; got ${String(h.alg)}`
    );
  }
  if (h.issuerId.length === 0) {
    throw new CoseSignParseError("sign_protected issuer_id must be non-empty");
  }
  requireVersion("sign_protected key_version", h.keyVersion, CoseSignParseError);
  const map = /* @__PURE__ */ new Map();
  map.set(ALG_LABEL, h.alg);
  map.set(LABEL_ISSUER_ID, h.issuerId);
  map.set(LABEL_KEY_VERSION, h.keyVersion);
  return encodeDeterministic(map);
}
function parseSignerProtectedHeaders(bytes2) {
  let decoded;
  try {
    decoded = decode(bytes2);
  } catch (err2) {
    const reason = err2 instanceof Error ? err2.message : String(err2);
    throw new CoseSignParseError(`sign_protected CBOR decode failed: ${reason}`);
  }
  if (!(decoded instanceof Map)) {
    throw new CoseSignParseError("sign_protected: expected CBOR map");
  }
  const map = decoded;
  rejectUnknownLabels(map, SIGNER_PROTECTED_LABELS, "sign_protected", CoseSignParseError);
  const alg = readInt(map.get(ALG_LABEL), "sign_protected alg");
  if (!RECEIPT_ALGS.includes(alg)) {
    throw new CoseSignParseError(
      `unsupported sign_protected alg ${String(alg)} \u2014 the substrate binds EdDSA (-8), ES256 (-7) and ESP256 (-9) only`
    );
  }
  const issuerId = readText(map.get(LABEL_ISSUER_ID), "sign_protected issuer_id");
  if (issuerId.length === 0) {
    throw new CoseSignParseError("sign_protected issuer_id must be non-empty");
  }
  const keyVersion = readKeyVersion(map.get(LABEL_KEY_VERSION), "sign_protected key_version", CoseSignParseError);
  return { alg, issuerId, keyVersion };
}
function buildMultiSignerSigStructure(bodyProtectedBytes, signProtectedBytes, payload) {
  const sigStructure = [
    SIG_STRUCTURE_CONTEXT_MULTI,
    bodyProtectedBytes,
    signProtectedBytes,
    new Uint8Array(0),
    payload
  ];
  return encodeDeterministic(sigStructure);
}
function buildCoseSign(bodyProtectedBytes, payload, signatures) {
  if (signatures.length === 0) {
    throw new CoseSignParseError("COSE_Sign envelope requires at least one signer");
  }
  const sigArray = [];
  for (let i = 0; i < signatures.length; i++) {
    const s = signatures[i];
    if (s.signature.length !== 64) {
      throw new CoseSignParseError(
        `signature[${String(i)}] must be 64 bytes (Ed25519); got ${String(s.signature.length)}`
      );
    }
    if (s.signUnprotectedHeaders.size > 0) {
      throw new CoseSignParseError(
        `signature[${String(i)}] sign_unprotected must be empty; the substrate binds an empty unprotected map`
      );
    }
    sigArray.push([s.signProtectedHeaders, /* @__PURE__ */ new Map(), s.signature]);
  }
  const array = [
    bodyProtectedBytes,
    /* @__PURE__ */ new Map(),
    payload,
    sigArray
  ];
  return encodeDeterministic(array);
}
function parseCoseSign(bytes2) {
  let decoded;
  try {
    decoded = decode(bytes2);
  } catch (err2) {
    const reason = err2 instanceof Error ? err2.message : String(err2);
    throw new CoseSignParseError(`envelope CBOR decode failed: ${reason}`);
  }
  if (!Array.isArray(decoded) || decoded.length !== 4) {
    throw new CoseSignParseError(
      "envelope must be a CBOR array of exactly 4 elements [body_protected, body_unprotected, payload, signatures]"
    );
  }
  const bodyProtectedBytes = readBytes(decoded[0], "envelope[0] body_protected");
  const bodyUnprotected = decoded[1];
  if (!(bodyUnprotected instanceof Map)) {
    throw new CoseSignParseError("envelope[1] body_unprotected must be a CBOR map");
  }
  if (bodyUnprotected.size > 0) {
    throw new CoseSignParseError(
      "the substrate binds an empty body_unprotected map; non-empty body_unprotected forbidden"
    );
  }
  const payload = readBytes(decoded[2], "envelope[2] payload");
  const sigsRaw = decoded[3];
  if (!Array.isArray(sigsRaw)) {
    throw new CoseSignParseError("envelope[3] signatures must be a CBOR array");
  }
  if (sigsRaw.length === 0) {
    throw new CoseSignParseError(
      "envelope[3] signatures must contain at least one COSE_Signature block"
    );
  }
  const signatures = [];
  for (let i = 0; i < sigsRaw.length; i++) {
    const entry = sigsRaw[i];
    if (!Array.isArray(entry) || entry.length !== 3) {
      throw new CoseSignParseError(
        `envelope[3] signatures[${String(i)}] must be a 3-element COSE_Signature array [sign_protected, sign_unprotected, signature]`
      );
    }
    const sp = readBytes(entry[0], `signatures[${String(i)}].sign_protected`);
    const su = entry[1];
    if (!(su instanceof Map)) {
      throw new CoseSignParseError(
        `signatures[${String(i)}].sign_unprotected must be a CBOR map`
      );
    }
    if (su.size > 0) {
      throw new CoseSignParseError(
        `signatures[${String(i)}].sign_unprotected must be empty; the substrate binds an empty unprotected map`
      );
    }
    const sig = readBytes(entry[2], `signatures[${String(i)}].signature`);
    if (sig.length !== 64) {
      throw new CoseSignParseError(
        `signatures[${String(i)}].signature must be 64 bytes (Ed25519); got ${String(sig.length)}`
      );
    }
    signatures.push({
      signProtectedHeaders: sp,
      signUnprotectedHeaders: /* @__PURE__ */ new Map(),
      signature: sig
    });
  }
  return {
    bodyProtectedHeaders: bodyProtectedBytes,
    bodyUnprotectedHeaders: /* @__PURE__ */ new Map(),
    payload,
    signatures
  };
}

// ../../node_modules/.pnpm/@noble+ed25519@2.1.0/node_modules/@noble/ed25519/index.js
var P = 2n ** 255n - 19n;
var N = 2n ** 252n + 27742317777372353535851937790883648493n;
var Gx = 0x216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51an;
var Gy = 0x6666666666666666666666666666666666666666666666666666666666666658n;
var CURVE = {
  a: -1n,
  // where a=-1, d = -(121665/121666) == -(121665 * inv(121666)) mod P
  d: 37095705934669439343138083508754565189542113879843219016388785533085940283555n,
  p: P,
  n: N,
  h: 8,
  Gx,
  Gy
  // field prime, curve (group) order, cofactor
};
var err = (m = "") => {
  throw new Error(m);
};
var str = (s) => typeof s === "string";
var isu8 = (a) => a instanceof Uint8Array || a != null && typeof a === "object" && a.constructor.name === "Uint8Array";
var au8 = (a, l) => (
  // is Uint8Array (of specific length)
  !isu8(a) || typeof l === "number" && l > 0 && a.length !== l ? err("Uint8Array of valid length expected") : a
);
var u8n = (data) => new Uint8Array(data);
var toU8 = (a, len) => au8(str(a) ? h2b(a) : u8n(au8(a)), len);
var mod = (a, b = P) => {
  let r = a % b;
  return r >= 0n ? r : b + r;
};
var isPoint = (p) => p instanceof Point ? p : err("Point expected");
var Point = class _Point {
  constructor(ex, ey, ez, et) {
    this.ex = ex;
    this.ey = ey;
    this.ez = ez;
    this.et = et;
  }
  static fromAffine(p) {
    return new _Point(p.x, p.y, 1n, mod(p.x * p.y));
  }
  static fromHex(hex, zip215 = false) {
    const { d } = CURVE;
    hex = toU8(hex, 32);
    const normed = hex.slice();
    const lastByte = hex[31];
    normed[31] = lastByte & ~128;
    const y = b2n_LE(normed);
    if (zip215 && !(0n <= y && y < 2n ** 256n))
      err("bad y coord 1");
    if (!zip215 && !(0n <= y && y < P))
      err("bad y coord 2");
    const y2 = mod(y * y);
    const u = mod(y2 - 1n);
    const v = mod(d * y2 + 1n);
    let { isValid, value: x } = uvRatio(u, v);
    if (!isValid)
      err("bad y coordinate 3");
    const isXOdd = (x & 1n) === 1n;
    const isLastByteOdd = (lastByte & 128) !== 0;
    if (!zip215 && x === 0n && isLastByteOdd)
      err("bad y coord 3");
    if (isLastByteOdd !== isXOdd)
      x = mod(-x);
    return new _Point(x, y, 1n, mod(x * y));
  }
  get x() {
    return this.toAffine().x;
  }
  // .x, .y will call expensive toAffine.
  get y() {
    return this.toAffine().y;
  }
  // Should be used with care.
  equals(other) {
    const { ex: X1, ey: Y1, ez: Z1 } = this;
    const { ex: X2, ey: Y2, ez: Z2 } = isPoint(other);
    const X1Z2 = mod(X1 * Z2), X2Z1 = mod(X2 * Z1);
    const Y1Z2 = mod(Y1 * Z2), Y2Z1 = mod(Y2 * Z1);
    return X1Z2 === X2Z1 && Y1Z2 === Y2Z1;
  }
  is0() {
    return this.equals(I);
  }
  negate() {
    return new _Point(mod(-this.ex), this.ey, this.ez, mod(-this.et));
  }
  double() {
    const { ex: X1, ey: Y1, ez: Z1 } = this;
    const { a } = CURVE;
    const A = mod(X1 * X1);
    const B2 = mod(Y1 * Y1);
    const C = mod(2n * mod(Z1 * Z1));
    const D = mod(a * A);
    const x1y1 = X1 + Y1;
    const E = mod(mod(x1y1 * x1y1) - A - B2);
    const G3 = D + B2;
    const F = G3 - C;
    const H = D - B2;
    const X3 = mod(E * F);
    const Y3 = mod(G3 * H);
    const T3 = mod(E * H);
    const Z3 = mod(F * G3);
    return new _Point(X3, Y3, Z3, T3);
  }
  add(other) {
    const { ex: X1, ey: Y1, ez: Z1, et: T1 } = this;
    const { ex: X2, ey: Y2, ez: Z2, et: T2 } = isPoint(other);
    const { a, d } = CURVE;
    const A = mod(X1 * X2);
    const B2 = mod(Y1 * Y2);
    const C = mod(T1 * d * T2);
    const D = mod(Z1 * Z2);
    const E = mod((X1 + Y1) * (X2 + Y2) - A - B2);
    const F = mod(D - C);
    const G3 = mod(D + C);
    const H = mod(B2 - a * A);
    const X3 = mod(E * F);
    const Y3 = mod(G3 * H);
    const T3 = mod(E * H);
    const Z3 = mod(F * G3);
    return new _Point(X3, Y3, Z3, T3);
  }
  mul(n, safe = true) {
    if (n === 0n)
      return safe === true ? err("cannot multiply by 0") : I;
    if (!(typeof n === "bigint" && 0n < n && n < N))
      err("invalid scalar, must be < L");
    if (!safe && this.is0() || n === 1n)
      return this;
    if (this.equals(G))
      return wNAF(n).p;
    let p = I, f = G;
    for (let d = this; n > 0n; d = d.double(), n >>= 1n) {
      if (n & 1n)
        p = p.add(d);
      else if (safe)
        f = f.add(d);
    }
    return p;
  }
  multiply(scalar) {
    return this.mul(scalar);
  }
  // Aliases for compatibilty
  clearCofactor() {
    return this.mul(BigInt(CURVE.h), false);
  }
  // multiply by cofactor
  isSmallOrder() {
    return this.clearCofactor().is0();
  }
  // check if P is small order
  isTorsionFree() {
    let p = this.mul(N / 2n, false).double();
    if (N % 2n)
      p = p.add(this);
    return p.is0();
  }
  toAffine() {
    const { ex: x, ey: y, ez: z } = this;
    if (this.equals(I))
      return { x: 0n, y: 1n };
    const iz = invert(z);
    if (mod(z * iz) !== 1n)
      err("invalid inverse");
    return { x: mod(x * iz), y: mod(y * iz) };
  }
  toRawBytes() {
    const { x, y } = this.toAffine();
    const b = n2b_32LE(y);
    b[31] |= x & 1n ? 128 : 0;
    return b;
  }
  toHex() {
    return b2h(this.toRawBytes());
  }
  // encode to hex string
};
Point.BASE = new Point(Gx, Gy, 1n, mod(Gx * Gy));
Point.ZERO = new Point(0n, 1n, 1n, 0n);
var { BASE: G, ZERO: I } = Point;
var padh = (num, pad) => num.toString(16).padStart(pad, "0");
var b2h = (b) => Array.from(b).map((e) => padh(e, 2)).join("");
var h2b = (hex) => {
  const l = hex.length;
  if (!str(hex) || l % 2)
    err("hex invalid 1");
  const arr = u8n(l / 2);
  for (let i = 0; i < arr.length; i++) {
    const j = i * 2;
    const h = hex.slice(j, j + 2);
    const b = Number.parseInt(h, 16);
    if (Number.isNaN(b) || b < 0)
      err("hex invalid 2");
    arr[i] = b;
  }
  return arr;
};
var n2b_32LE = (num) => h2b(padh(num, 32 * 2)).reverse();
var b2n_LE = (b) => BigInt("0x" + b2h(u8n(au8(b)).reverse()));
var concatB = (...arrs) => {
  const r = u8n(arrs.reduce((sum, a) => sum + au8(a).length, 0));
  let pad = 0;
  arrs.forEach((a) => {
    r.set(a, pad);
    pad += a.length;
  });
  return r;
};
var invert = (num, md = P) => {
  if (num === 0n || md <= 0n)
    err("no inverse n=" + num + " mod=" + md);
  let a = mod(num, md), b = md, x = 0n, y = 1n, u = 1n, v = 0n;
  while (a !== 0n) {
    const q = b / a, r = b % a;
    const m = x - u * q, n = y - v * q;
    b = a, a = r, x = u, y = v, u = m, v = n;
  }
  return b === 1n ? mod(x, md) : err("no inverse");
};
var pow2 = (x, power) => {
  let r = x;
  while (power-- > 0n) {
    r *= r;
    r %= P;
  }
  return r;
};
var pow_2_252_3 = (x) => {
  const x2 = x * x % P;
  const b2 = x2 * x % P;
  const b4 = pow2(b2, 2n) * b2 % P;
  const b5 = pow2(b4, 1n) * x % P;
  const b10 = pow2(b5, 5n) * b5 % P;
  const b20 = pow2(b10, 10n) * b10 % P;
  const b40 = pow2(b20, 20n) * b20 % P;
  const b80 = pow2(b40, 40n) * b40 % P;
  const b160 = pow2(b80, 80n) * b80 % P;
  const b240 = pow2(b160, 80n) * b80 % P;
  const b250 = pow2(b240, 10n) * b10 % P;
  const pow_p_5_8 = pow2(b250, 2n) * x % P;
  return { pow_p_5_8, b2 };
};
var RM1 = 19681161376707505956807079304988542015446066515923890162744021073123829784752n;
var uvRatio = (u, v) => {
  const v3 = mod(v * v * v);
  const v7 = mod(v3 * v3 * v);
  const pow = pow_2_252_3(u * v7).pow_p_5_8;
  let x = mod(u * v3 * pow);
  const vx2 = mod(v * x * x);
  const root1 = x;
  const root2 = mod(x * RM1);
  const useRoot1 = vx2 === u;
  const useRoot2 = vx2 === mod(-u);
  const noRoot = vx2 === mod(-u * RM1);
  if (useRoot1)
    x = root1;
  if (useRoot2 || noRoot)
    x = root2;
  if ((mod(x) & 1n) === 1n)
    x = mod(-x);
  return { isValid: useRoot1 || useRoot2, value: x };
};
var modL_LE = (hash) => mod(b2n_LE(hash), N);
var _shaS;
var sha512a = (...m) => etc.sha512Async(...m);
var sha512s = (...m) => (
  // Sync SHA512, not set by default
  typeof _shaS === "function" ? _shaS(...m) : err("etc.sha512Sync not set")
);
var hash2extK = (hashed) => {
  const head = hashed.slice(0, 32);
  head[0] &= 248;
  head[31] &= 127;
  head[31] |= 64;
  const prefix = hashed.slice(32, 64);
  const scalar = modL_LE(head);
  const point = G.mul(scalar);
  const pointBytes = point.toRawBytes();
  return { head, prefix, scalar, point, pointBytes };
};
var getExtendedPublicKey = (priv) => hash2extK(sha512s(toU8(priv, 32)));
var getPublicKey = (priv) => getExtendedPublicKey(priv).pointBytes;
function hashFinish(asynchronous, res) {
  if (asynchronous)
    return sha512a(res.hashable).then(res.finish);
  return res.finish(sha512s(res.hashable));
}
var _sign = (e, rBytes, msg) => {
  const { pointBytes: P3, scalar: s } = e;
  const r = modL_LE(rBytes);
  const R = G.mul(r).toRawBytes();
  const hashable = concatB(R, P3, msg);
  const finish = (hashed) => {
    const S = mod(r + modL_LE(hashed) * s, N);
    return au8(concatB(R, n2b_32LE(S)), 64);
  };
  return { hashable, finish };
};
var sign = (msg, privKey) => {
  const m = toU8(msg);
  const e = getExtendedPublicKey(privKey);
  const rBytes = sha512s(e.prefix, m);
  return hashFinish(false, _sign(e, rBytes, m));
};
var dvo = { zip215: true };
var _verify = (sig, msg, pub, opts = dvo) => {
  msg = toU8(msg);
  sig = toU8(sig, 64);
  const { zip215 } = opts;
  let A, R, s, SB, hashable = new Uint8Array();
  try {
    A = Point.fromHex(pub, zip215);
    R = Point.fromHex(sig.slice(0, 32), zip215);
    s = b2n_LE(sig.slice(32, 64));
    SB = G.mul(s, false);
    hashable = concatB(R.toRawBytes(), A.toRawBytes(), msg);
  } catch (error) {
  }
  const finish = (hashed) => {
    if (SB == null)
      return false;
    if (!zip215 && A.isSmallOrder())
      return false;
    const k = modL_LE(hashed);
    const RkA = R.add(A.mul(k, false));
    return RkA.add(SB.negate()).clearCofactor().is0();
  };
  return { hashable, finish };
};
var verify = (s, m, p, opts = dvo) => hashFinish(false, _verify(s, m, p, opts));
var cr = () => (
  // We support: 1) browsers 2) node.js 19+
  typeof globalThis === "object" && "crypto" in globalThis ? globalThis.crypto : void 0
);
var etc = {
  bytesToHex: b2h,
  hexToBytes: h2b,
  concatBytes: concatB,
  mod,
  invert,
  randomBytes: (len = 32) => {
    const crypto = cr();
    if (!crypto || !crypto.getRandomValues)
      err("crypto.getRandomValues must be defined");
    return crypto.getRandomValues(u8n(len));
  },
  sha512Async: async (...messages) => {
    const crypto = cr();
    if (!crypto || !crypto.subtle)
      err("crypto.subtle or etc.sha512Async must be defined");
    const m = concatB(...messages);
    return u8n(await crypto.subtle.digest("SHA-512", m.buffer));
  },
  sha512Sync: void 0
  // Actual logic below
};
Object.defineProperties(etc, { sha512Sync: {
  configurable: false,
  get() {
    return _shaS;
  },
  set(f) {
    if (!_shaS)
      _shaS = f;
  }
} });
var W = 8;
var precompute = () => {
  const points = [];
  const windows = 256 / W + 1;
  let p = G, b = p;
  for (let w = 0; w < windows; w++) {
    b = p;
    points.push(b);
    for (let i = 1; i < 2 ** (W - 1); i++) {
      b = b.add(p);
      points.push(b);
    }
    p = b.double();
  }
  return points;
};
var Gpows = void 0;
var wNAF = (n) => {
  const comp = Gpows || (Gpows = precompute());
  const neg = (cnd, p2) => {
    let n2 = p2.negate();
    return cnd ? n2 : p2;
  };
  let p = I, f = G;
  const windows = 1 + 256 / W;
  const wsize = 2 ** (W - 1);
  const mask = BigInt(2 ** W - 1);
  const maxNum = 2 ** W;
  const shiftBy = BigInt(W);
  for (let w = 0; w < windows; w++) {
    const off = w * wsize;
    let wbits = Number(n & mask);
    n >>= shiftBy;
    if (wbits > wsize) {
      wbits -= maxNum;
      n += 1n;
    }
    const off1 = off, off2 = off + Math.abs(wbits) - 1;
    const cnd1 = w % 2 !== 0, cnd2 = wbits < 0;
    if (wbits === 0) {
      f = f.add(neg(cnd1, comp[off1]));
    } else {
      p = p.add(neg(cnd2, comp[off2]));
    }
  }
  return { p, f };
};

// ../../node_modules/.pnpm/@noble+hashes@1.5.0/node_modules/@noble/hashes/esm/_assert.js
function isBytes(a) {
  return a instanceof Uint8Array || a != null && typeof a === "object" && a.constructor.name === "Uint8Array";
}
function bytes(b, ...lengths) {
  if (!isBytes(b))
    throw new Error("Uint8Array expected");
  if (lengths.length > 0 && !lengths.includes(b.length))
    throw new Error(`Uint8Array expected of length ${lengths}, not of length=${b.length}`);
}
function exists(instance, checkFinished = true) {
  if (instance.destroyed)
    throw new Error("Hash instance has been destroyed");
  if (checkFinished && instance.finished)
    throw new Error("Hash#digest() has already been called");
}
function output(out, instance) {
  bytes(out);
  const min = instance.outputLen;
  if (out.length < min) {
    throw new Error(`digestInto() expects output buffer of length at least ${min}`);
  }
}

// ../../node_modules/.pnpm/@noble+hashes@1.5.0/node_modules/@noble/hashes/esm/utils.js
var createView = (arr) => new DataView(arr.buffer, arr.byteOffset, arr.byteLength);
var rotr = (word, shift) => word << 32 - shift | word >>> shift;
var isLE = new Uint8Array(new Uint32Array([287454020]).buffer)[0] === 68;
function utf8ToBytes(str2) {
  if (typeof str2 !== "string")
    throw new Error(`utf8ToBytes expected string, got ${typeof str2}`);
  return new Uint8Array(new TextEncoder().encode(str2));
}
function toBytes(data) {
  if (typeof data === "string")
    data = utf8ToBytes(data);
  bytes(data);
  return data;
}
var Hash = class {
  // Safe version that clones internal state
  clone() {
    return this._cloneInto();
  }
};
var toStr = {}.toString;
function wrapConstructor(hashCons) {
  const hashC = (msg) => hashCons().update(toBytes(msg)).digest();
  const tmp = hashCons();
  hashC.outputLen = tmp.outputLen;
  hashC.blockLen = tmp.blockLen;
  hashC.create = () => hashCons();
  return hashC;
}

// ../../node_modules/.pnpm/@noble+hashes@1.5.0/node_modules/@noble/hashes/esm/_md.js
function setBigUint64(view, byteOffset, value, isLE2) {
  if (typeof view.setBigUint64 === "function")
    return view.setBigUint64(byteOffset, value, isLE2);
  const _32n2 = BigInt(32);
  const _u32_max = BigInt(4294967295);
  const wh = Number(value >> _32n2 & _u32_max);
  const wl = Number(value & _u32_max);
  const h = isLE2 ? 4 : 0;
  const l = isLE2 ? 0 : 4;
  view.setUint32(byteOffset + h, wh, isLE2);
  view.setUint32(byteOffset + l, wl, isLE2);
}
var Chi = (a, b, c) => a & b ^ ~a & c;
var Maj = (a, b, c) => a & b ^ a & c ^ b & c;
var HashMD = class extends Hash {
  constructor(blockLen, outputLen, padOffset, isLE2) {
    super();
    this.blockLen = blockLen;
    this.outputLen = outputLen;
    this.padOffset = padOffset;
    this.isLE = isLE2;
    this.finished = false;
    this.length = 0;
    this.pos = 0;
    this.destroyed = false;
    this.buffer = new Uint8Array(blockLen);
    this.view = createView(this.buffer);
  }
  update(data) {
    exists(this);
    const { view, buffer, blockLen } = this;
    data = toBytes(data);
    const len = data.length;
    for (let pos = 0; pos < len; ) {
      const take = Math.min(blockLen - this.pos, len - pos);
      if (take === blockLen) {
        const dataView = createView(data);
        for (; blockLen <= len - pos; pos += blockLen)
          this.process(dataView, pos);
        continue;
      }
      buffer.set(data.subarray(pos, pos + take), this.pos);
      this.pos += take;
      pos += take;
      if (this.pos === blockLen) {
        this.process(view, 0);
        this.pos = 0;
      }
    }
    this.length += data.length;
    this.roundClean();
    return this;
  }
  digestInto(out) {
    exists(this);
    output(out, this);
    this.finished = true;
    const { buffer, view, blockLen, isLE: isLE2 } = this;
    let { pos } = this;
    buffer[pos++] = 128;
    this.buffer.subarray(pos).fill(0);
    if (this.padOffset > blockLen - pos) {
      this.process(view, 0);
      pos = 0;
    }
    for (let i = pos; i < blockLen; i++)
      buffer[i] = 0;
    setBigUint64(view, blockLen - 8, BigInt(this.length * 8), isLE2);
    this.process(view, 0);
    const oview = createView(out);
    const len = this.outputLen;
    if (len % 4)
      throw new Error("_sha2: outputLen should be aligned to 32bit");
    const outLen = len / 4;
    const state = this.get();
    if (outLen > state.length)
      throw new Error("_sha2: outputLen bigger than state");
    for (let i = 0; i < outLen; i++)
      oview.setUint32(4 * i, state[i], isLE2);
  }
  digest() {
    const { buffer, outputLen } = this;
    this.digestInto(buffer);
    const res = buffer.slice(0, outputLen);
    this.destroy();
    return res;
  }
  _cloneInto(to) {
    to || (to = new this.constructor());
    to.set(...this.get());
    const { blockLen, buffer, length, finished, destroyed, pos } = this;
    to.length = length;
    to.pos = pos;
    to.finished = finished;
    to.destroyed = destroyed;
    if (length % blockLen)
      to.buffer.set(buffer);
    return to;
  }
};

// ../../node_modules/.pnpm/@noble+hashes@1.5.0/node_modules/@noble/hashes/esm/sha256.js
var SHA256_K = /* @__PURE__ */ new Uint32Array([
  1116352408,
  1899447441,
  3049323471,
  3921009573,
  961987163,
  1508970993,
  2453635748,
  2870763221,
  3624381080,
  310598401,
  607225278,
  1426881987,
  1925078388,
  2162078206,
  2614888103,
  3248222580,
  3835390401,
  4022224774,
  264347078,
  604807628,
  770255983,
  1249150122,
  1555081692,
  1996064986,
  2554220882,
  2821834349,
  2952996808,
  3210313671,
  3336571891,
  3584528711,
  113926993,
  338241895,
  666307205,
  773529912,
  1294757372,
  1396182291,
  1695183700,
  1986661051,
  2177026350,
  2456956037,
  2730485921,
  2820302411,
  3259730800,
  3345764771,
  3516065817,
  3600352804,
  4094571909,
  275423344,
  430227734,
  506948616,
  659060556,
  883997877,
  958139571,
  1322822218,
  1537002063,
  1747873779,
  1955562222,
  2024104815,
  2227730452,
  2361852424,
  2428436474,
  2756734187,
  3204031479,
  3329325298
]);
var SHA256_IV = /* @__PURE__ */ new Uint32Array([
  1779033703,
  3144134277,
  1013904242,
  2773480762,
  1359893119,
  2600822924,
  528734635,
  1541459225
]);
var SHA256_W = /* @__PURE__ */ new Uint32Array(64);
var SHA256 = class extends HashMD {
  constructor() {
    super(64, 32, 8, false);
    this.A = SHA256_IV[0] | 0;
    this.B = SHA256_IV[1] | 0;
    this.C = SHA256_IV[2] | 0;
    this.D = SHA256_IV[3] | 0;
    this.E = SHA256_IV[4] | 0;
    this.F = SHA256_IV[5] | 0;
    this.G = SHA256_IV[6] | 0;
    this.H = SHA256_IV[7] | 0;
  }
  get() {
    const { A, B: B2, C, D, E, F, G: G3, H } = this;
    return [A, B2, C, D, E, F, G3, H];
  }
  // prettier-ignore
  set(A, B2, C, D, E, F, G3, H) {
    this.A = A | 0;
    this.B = B2 | 0;
    this.C = C | 0;
    this.D = D | 0;
    this.E = E | 0;
    this.F = F | 0;
    this.G = G3 | 0;
    this.H = H | 0;
  }
  process(view, offset) {
    for (let i = 0; i < 16; i++, offset += 4)
      SHA256_W[i] = view.getUint32(offset, false);
    for (let i = 16; i < 64; i++) {
      const W15 = SHA256_W[i - 15];
      const W2 = SHA256_W[i - 2];
      const s0 = rotr(W15, 7) ^ rotr(W15, 18) ^ W15 >>> 3;
      const s1 = rotr(W2, 17) ^ rotr(W2, 19) ^ W2 >>> 10;
      SHA256_W[i] = s1 + SHA256_W[i - 7] + s0 + SHA256_W[i - 16] | 0;
    }
    let { A, B: B2, C, D, E, F, G: G3, H } = this;
    for (let i = 0; i < 64; i++) {
      const sigma1 = rotr(E, 6) ^ rotr(E, 11) ^ rotr(E, 25);
      const T1 = H + sigma1 + Chi(E, F, G3) + SHA256_K[i] + SHA256_W[i] | 0;
      const sigma0 = rotr(A, 2) ^ rotr(A, 13) ^ rotr(A, 22);
      const T2 = sigma0 + Maj(A, B2, C) | 0;
      H = G3;
      G3 = F;
      F = E;
      E = D + T1 | 0;
      D = C;
      C = B2;
      B2 = A;
      A = T1 + T2 | 0;
    }
    A = A + this.A | 0;
    B2 = B2 + this.B | 0;
    C = C + this.C | 0;
    D = D + this.D | 0;
    E = E + this.E | 0;
    F = F + this.F | 0;
    G3 = G3 + this.G | 0;
    H = H + this.H | 0;
    this.set(A, B2, C, D, E, F, G3, H);
  }
  roundClean() {
    SHA256_W.fill(0);
  }
  destroy() {
    this.set(0, 0, 0, 0, 0, 0, 0, 0);
    this.buffer.fill(0);
  }
};
var sha256 = /* @__PURE__ */ wrapConstructor(() => new SHA256());

// ../../node_modules/.pnpm/@noble+hashes@1.5.0/node_modules/@noble/hashes/esm/_u64.js
var U32_MASK64 = /* @__PURE__ */ BigInt(2 ** 32 - 1);
var _32n = /* @__PURE__ */ BigInt(32);
function fromBig(n, le = false) {
  if (le)
    return { h: Number(n & U32_MASK64), l: Number(n >> _32n & U32_MASK64) };
  return { h: Number(n >> _32n & U32_MASK64) | 0, l: Number(n & U32_MASK64) | 0 };
}
function split(lst, le = false) {
  let Ah = new Uint32Array(lst.length);
  let Al = new Uint32Array(lst.length);
  for (let i = 0; i < lst.length; i++) {
    const { h, l } = fromBig(lst[i], le);
    [Ah[i], Al[i]] = [h, l];
  }
  return [Ah, Al];
}
var toBig = (h, l) => BigInt(h >>> 0) << _32n | BigInt(l >>> 0);
var shrSH = (h, _l, s) => h >>> s;
var shrSL = (h, l, s) => h << 32 - s | l >>> s;
var rotrSH = (h, l, s) => h >>> s | l << 32 - s;
var rotrSL = (h, l, s) => h << 32 - s | l >>> s;
var rotrBH = (h, l, s) => h << 64 - s | l >>> s - 32;
var rotrBL = (h, l, s) => h >>> s - 32 | l << 64 - s;
var rotr32H = (_h, l) => l;
var rotr32L = (h, _l) => h;
var rotlSH = (h, l, s) => h << s | l >>> 32 - s;
var rotlSL = (h, l, s) => l << s | h >>> 32 - s;
var rotlBH = (h, l, s) => l << s - 32 | h >>> 64 - s;
var rotlBL = (h, l, s) => h << s - 32 | l >>> 64 - s;
function add(Ah, Al, Bh, Bl) {
  const l = (Al >>> 0) + (Bl >>> 0);
  return { h: Ah + Bh + (l / 2 ** 32 | 0) | 0, l: l | 0 };
}
var add3L = (Al, Bl, Cl) => (Al >>> 0) + (Bl >>> 0) + (Cl >>> 0);
var add3H = (low, Ah, Bh, Ch) => Ah + Bh + Ch + (low / 2 ** 32 | 0) | 0;
var add4L = (Al, Bl, Cl, Dl) => (Al >>> 0) + (Bl >>> 0) + (Cl >>> 0) + (Dl >>> 0);
var add4H = (low, Ah, Bh, Ch, Dh) => Ah + Bh + Ch + Dh + (low / 2 ** 32 | 0) | 0;
var add5L = (Al, Bl, Cl, Dl, El) => (Al >>> 0) + (Bl >>> 0) + (Cl >>> 0) + (Dl >>> 0) + (El >>> 0);
var add5H = (low, Ah, Bh, Ch, Dh, Eh) => Ah + Bh + Ch + Dh + Eh + (low / 2 ** 32 | 0) | 0;
var u64 = {
  fromBig,
  split,
  toBig,
  shrSH,
  shrSL,
  rotrSH,
  rotrSL,
  rotrBH,
  rotrBL,
  rotr32H,
  rotr32L,
  rotlSH,
  rotlSL,
  rotlBH,
  rotlBL,
  add,
  add3L,
  add3H,
  add4L,
  add4H,
  add5H,
  add5L
};
var u64_default = u64;

// ../../node_modules/.pnpm/@noble+hashes@1.5.0/node_modules/@noble/hashes/esm/sha512.js
var [SHA512_Kh, SHA512_Kl] = /* @__PURE__ */ (() => u64_default.split([
  "0x428a2f98d728ae22",
  "0x7137449123ef65cd",
  "0xb5c0fbcfec4d3b2f",
  "0xe9b5dba58189dbbc",
  "0x3956c25bf348b538",
  "0x59f111f1b605d019",
  "0x923f82a4af194f9b",
  "0xab1c5ed5da6d8118",
  "0xd807aa98a3030242",
  "0x12835b0145706fbe",
  "0x243185be4ee4b28c",
  "0x550c7dc3d5ffb4e2",
  "0x72be5d74f27b896f",
  "0x80deb1fe3b1696b1",
  "0x9bdc06a725c71235",
  "0xc19bf174cf692694",
  "0xe49b69c19ef14ad2",
  "0xefbe4786384f25e3",
  "0x0fc19dc68b8cd5b5",
  "0x240ca1cc77ac9c65",
  "0x2de92c6f592b0275",
  "0x4a7484aa6ea6e483",
  "0x5cb0a9dcbd41fbd4",
  "0x76f988da831153b5",
  "0x983e5152ee66dfab",
  "0xa831c66d2db43210",
  "0xb00327c898fb213f",
  "0xbf597fc7beef0ee4",
  "0xc6e00bf33da88fc2",
  "0xd5a79147930aa725",
  "0x06ca6351e003826f",
  "0x142929670a0e6e70",
  "0x27b70a8546d22ffc",
  "0x2e1b21385c26c926",
  "0x4d2c6dfc5ac42aed",
  "0x53380d139d95b3df",
  "0x650a73548baf63de",
  "0x766a0abb3c77b2a8",
  "0x81c2c92e47edaee6",
  "0x92722c851482353b",
  "0xa2bfe8a14cf10364",
  "0xa81a664bbc423001",
  "0xc24b8b70d0f89791",
  "0xc76c51a30654be30",
  "0xd192e819d6ef5218",
  "0xd69906245565a910",
  "0xf40e35855771202a",
  "0x106aa07032bbd1b8",
  "0x19a4c116b8d2d0c8",
  "0x1e376c085141ab53",
  "0x2748774cdf8eeb99",
  "0x34b0bcb5e19b48a8",
  "0x391c0cb3c5c95a63",
  "0x4ed8aa4ae3418acb",
  "0x5b9cca4f7763e373",
  "0x682e6ff3d6b2b8a3",
  "0x748f82ee5defb2fc",
  "0x78a5636f43172f60",
  "0x84c87814a1f0ab72",
  "0x8cc702081a6439ec",
  "0x90befffa23631e28",
  "0xa4506cebde82bde9",
  "0xbef9a3f7b2c67915",
  "0xc67178f2e372532b",
  "0xca273eceea26619c",
  "0xd186b8c721c0c207",
  "0xeada7dd6cde0eb1e",
  "0xf57d4f7fee6ed178",
  "0x06f067aa72176fba",
  "0x0a637dc5a2c898a6",
  "0x113f9804bef90dae",
  "0x1b710b35131c471b",
  "0x28db77f523047d84",
  "0x32caab7b40c72493",
  "0x3c9ebe0a15c9bebc",
  "0x431d67c49c100d4c",
  "0x4cc5d4becb3e42b6",
  "0x597f299cfc657e2a",
  "0x5fcb6fab3ad6faec",
  "0x6c44198c4a475817"
].map((n) => BigInt(n))))();
var SHA512_W_H = /* @__PURE__ */ new Uint32Array(80);
var SHA512_W_L = /* @__PURE__ */ new Uint32Array(80);
var SHA512 = class extends HashMD {
  constructor() {
    super(128, 64, 16, false);
    this.Ah = 1779033703 | 0;
    this.Al = 4089235720 | 0;
    this.Bh = 3144134277 | 0;
    this.Bl = 2227873595 | 0;
    this.Ch = 1013904242 | 0;
    this.Cl = 4271175723 | 0;
    this.Dh = 2773480762 | 0;
    this.Dl = 1595750129 | 0;
    this.Eh = 1359893119 | 0;
    this.El = 2917565137 | 0;
    this.Fh = 2600822924 | 0;
    this.Fl = 725511199 | 0;
    this.Gh = 528734635 | 0;
    this.Gl = 4215389547 | 0;
    this.Hh = 1541459225 | 0;
    this.Hl = 327033209 | 0;
  }
  // prettier-ignore
  get() {
    const { Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl } = this;
    return [Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl];
  }
  // prettier-ignore
  set(Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl) {
    this.Ah = Ah | 0;
    this.Al = Al | 0;
    this.Bh = Bh | 0;
    this.Bl = Bl | 0;
    this.Ch = Ch | 0;
    this.Cl = Cl | 0;
    this.Dh = Dh | 0;
    this.Dl = Dl | 0;
    this.Eh = Eh | 0;
    this.El = El | 0;
    this.Fh = Fh | 0;
    this.Fl = Fl | 0;
    this.Gh = Gh | 0;
    this.Gl = Gl | 0;
    this.Hh = Hh | 0;
    this.Hl = Hl | 0;
  }
  process(view, offset) {
    for (let i = 0; i < 16; i++, offset += 4) {
      SHA512_W_H[i] = view.getUint32(offset);
      SHA512_W_L[i] = view.getUint32(offset += 4);
    }
    for (let i = 16; i < 80; i++) {
      const W15h = SHA512_W_H[i - 15] | 0;
      const W15l = SHA512_W_L[i - 15] | 0;
      const s0h = u64_default.rotrSH(W15h, W15l, 1) ^ u64_default.rotrSH(W15h, W15l, 8) ^ u64_default.shrSH(W15h, W15l, 7);
      const s0l = u64_default.rotrSL(W15h, W15l, 1) ^ u64_default.rotrSL(W15h, W15l, 8) ^ u64_default.shrSL(W15h, W15l, 7);
      const W2h = SHA512_W_H[i - 2] | 0;
      const W2l = SHA512_W_L[i - 2] | 0;
      const s1h = u64_default.rotrSH(W2h, W2l, 19) ^ u64_default.rotrBH(W2h, W2l, 61) ^ u64_default.shrSH(W2h, W2l, 6);
      const s1l = u64_default.rotrSL(W2h, W2l, 19) ^ u64_default.rotrBL(W2h, W2l, 61) ^ u64_default.shrSL(W2h, W2l, 6);
      const SUMl = u64_default.add4L(s0l, s1l, SHA512_W_L[i - 7], SHA512_W_L[i - 16]);
      const SUMh = u64_default.add4H(SUMl, s0h, s1h, SHA512_W_H[i - 7], SHA512_W_H[i - 16]);
      SHA512_W_H[i] = SUMh | 0;
      SHA512_W_L[i] = SUMl | 0;
    }
    let { Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl } = this;
    for (let i = 0; i < 80; i++) {
      const sigma1h = u64_default.rotrSH(Eh, El, 14) ^ u64_default.rotrSH(Eh, El, 18) ^ u64_default.rotrBH(Eh, El, 41);
      const sigma1l = u64_default.rotrSL(Eh, El, 14) ^ u64_default.rotrSL(Eh, El, 18) ^ u64_default.rotrBL(Eh, El, 41);
      const CHIh = Eh & Fh ^ ~Eh & Gh;
      const CHIl = El & Fl ^ ~El & Gl;
      const T1ll = u64_default.add5L(Hl, sigma1l, CHIl, SHA512_Kl[i], SHA512_W_L[i]);
      const T1h = u64_default.add5H(T1ll, Hh, sigma1h, CHIh, SHA512_Kh[i], SHA512_W_H[i]);
      const T1l = T1ll | 0;
      const sigma0h = u64_default.rotrSH(Ah, Al, 28) ^ u64_default.rotrBH(Ah, Al, 34) ^ u64_default.rotrBH(Ah, Al, 39);
      const sigma0l = u64_default.rotrSL(Ah, Al, 28) ^ u64_default.rotrBL(Ah, Al, 34) ^ u64_default.rotrBL(Ah, Al, 39);
      const MAJh = Ah & Bh ^ Ah & Ch ^ Bh & Ch;
      const MAJl = Al & Bl ^ Al & Cl ^ Bl & Cl;
      Hh = Gh | 0;
      Hl = Gl | 0;
      Gh = Fh | 0;
      Gl = Fl | 0;
      Fh = Eh | 0;
      Fl = El | 0;
      ({ h: Eh, l: El } = u64_default.add(Dh | 0, Dl | 0, T1h | 0, T1l | 0));
      Dh = Ch | 0;
      Dl = Cl | 0;
      Ch = Bh | 0;
      Cl = Bl | 0;
      Bh = Ah | 0;
      Bl = Al | 0;
      const All = u64_default.add3L(T1l, sigma0l, MAJl);
      Ah = u64_default.add3H(All, T1h, sigma0h, MAJh);
      Al = All | 0;
    }
    ({ h: Ah, l: Al } = u64_default.add(this.Ah | 0, this.Al | 0, Ah | 0, Al | 0));
    ({ h: Bh, l: Bl } = u64_default.add(this.Bh | 0, this.Bl | 0, Bh | 0, Bl | 0));
    ({ h: Ch, l: Cl } = u64_default.add(this.Ch | 0, this.Cl | 0, Ch | 0, Cl | 0));
    ({ h: Dh, l: Dl } = u64_default.add(this.Dh | 0, this.Dl | 0, Dh | 0, Dl | 0));
    ({ h: Eh, l: El } = u64_default.add(this.Eh | 0, this.El | 0, Eh | 0, El | 0));
    ({ h: Fh, l: Fl } = u64_default.add(this.Fh | 0, this.Fl | 0, Fh | 0, Fl | 0));
    ({ h: Gh, l: Gl } = u64_default.add(this.Gh | 0, this.Gl | 0, Gh | 0, Gl | 0));
    ({ h: Hh, l: Hl } = u64_default.add(this.Hh | 0, this.Hl | 0, Hh | 0, Hl | 0));
    this.set(Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl);
  }
  roundClean() {
    SHA512_W_H.fill(0);
    SHA512_W_L.fill(0);
  }
  destroy() {
    this.buffer.fill(0);
    this.set(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
  }
};
var sha512 = /* @__PURE__ */ wrapConstructor(() => new SHA512());

// ../core/src/primitives.ts
var concat = (...arrays) => {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
};
etc.sha512Sync = (...messages) => sha512(concat(...messages));
function ed25519Sign(message, privateKey) {
  if (privateKey.length !== 32) {
    throw new Error(`Ed25519 secret key must be 32 bytes; got ${String(privateKey.length)}`);
  }
  return sign(message, privateKey);
}
function ed25519Verify(message, signature, publicKey) {
  if (signature.length !== 64) return false;
  if (publicKey.length !== 32) return false;
  try {
    return verify(signature, message, publicKey);
  } catch {
    return false;
  }
}
function ed25519PublicKey(privateKey) {
  if (privateKey.length !== 32) {
    throw new Error(`Ed25519 secret key must be 32 bytes; got ${String(privateKey.length)}`);
  }
  return getPublicKey(privateKey);
}
function sha2562(input) {
  return sha256(input);
}
function zeroizeSecretKey(buf) {
  buf.fill(0);
}

// ../core/src/p256.ts
var P2 = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
var N2 = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
var B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
var GX = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n;
var GY = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n;
var INF = { x: 1n, y: 1n, z: 0n };
function mod2(a, m) {
  const r = a % m;
  return r >= 0n ? r : r + m;
}
function inv(a, m) {
  let t = 0n;
  let newT = 1n;
  let r = m;
  let newR = mod2(a, m);
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  return mod2(t, m);
}
function isInf(p) {
  return p.z === 0n;
}
function double(p) {
  if (isInf(p) || p.y === 0n) return INF;
  const delta = mod2(p.z * p.z, P2);
  const gamma = mod2(p.y * p.y, P2);
  const beta = mod2(p.x * gamma, P2);
  const alpha = mod2(3n * (p.x - delta) * (p.x + delta), P2);
  const x3 = mod2(alpha * alpha - 8n * beta, P2);
  const z3 = mod2((p.y + p.z) * (p.y + p.z) - gamma - delta, P2);
  const y3 = mod2(alpha * (4n * beta - x3) - 8n * gamma * gamma, P2);
  return { x: x3, y: y3, z: z3 };
}
function add2(p, q) {
  if (isInf(p)) return q;
  if (isInf(q)) return p;
  const z1z1 = mod2(p.z * p.z, P2);
  const z2z2 = mod2(q.z * q.z, P2);
  const u1 = mod2(p.x * z2z2, P2);
  const u2 = mod2(q.x * z1z1, P2);
  const s1 = mod2(p.y * q.z * z2z2, P2);
  const s2 = mod2(q.y * p.z * z1z1, P2);
  const h = mod2(u2 - u1, P2);
  const r = mod2(s2 - s1, P2);
  if (h === 0n) {
    return r === 0n ? double(p) : INF;
  }
  const hh = mod2(h * h, P2);
  const hhh = mod2(h * hh, P2);
  const v = mod2(u1 * hh, P2);
  const x3 = mod2(r * r - hhh - 2n * v, P2);
  const y3 = mod2(r * (v - x3) - s1 * hhh, P2);
  const z3 = mod2(p.z * q.z * h, P2);
  return { x: x3, y: y3, z: z3 };
}
var G2 = { x: GX, y: GY, z: 1n };
function mulAdd(u1, u2, q) {
  const gq = add2(G2, q);
  let acc = INF;
  const bits = Math.max(u1.toString(2).length, u2.toString(2).length);
  for (let i = bits - 1; i >= 0; i--) {
    acc = double(acc);
    const b1 = (u1 >> BigInt(i) & 1n) === 1n;
    const b2 = (u2 >> BigInt(i) & 1n) === 1n;
    if (b1 && b2) acc = add2(acc, gq);
    else if (b1) acc = add2(acc, G2);
    else if (b2) acc = add2(acc, q);
  }
  return acc;
}
function bytesToBig(b) {
  let v = 0n;
  for (const byte of b) v = v << 8n | BigInt(byte);
  return v;
}
function p256IsValidPublicKey(publicKey) {
  if (publicKey.length !== 65 || publicKey[0] !== 4) return false;
  const x = bytesToBig(publicKey.subarray(1, 33));
  const y = bytesToBig(publicKey.subarray(33, 65));
  if (x >= P2 || y >= P2) return false;
  const lhs = mod2(y * y, P2);
  const rhs = mod2(x * x * x - 3n * x + B, P2);
  return lhs === rhs;
}
function p256Verify(message, signature, publicKey) {
  if (signature.length !== 64) return false;
  if (!p256IsValidPublicKey(publicKey)) return false;
  const r = bytesToBig(signature.subarray(0, 32));
  const s = bytesToBig(signature.subarray(32, 64));
  if (r < 1n || r >= N2 || s < 1n || s >= N2) return false;
  const e = bytesToBig(sha2562(message));
  const w = inv(s, N2);
  const u1 = mod2(e * w, N2);
  const u2 = mod2(r * w, N2);
  const q = { x: bytesToBig(publicKey.subarray(1, 33)), y: bytesToBig(publicKey.subarray(33, 65)), z: 1n };
  const pt = mulAdd(u1, u2, q);
  if (isInf(pt)) return false;
  const zi = inv(pt.z, P2);
  const x = mod2(pt.x * zi * zi, P2);
  return mod2(x, N2) === r;
}

// ../core/src/revocation-evidence.ts
function lookupRevocation(set, keyIds) {
  if (set === void 0) return "MISSING";
  if (set === null || typeof set !== "object" || Array.isArray(set)) return "INVALID";
  let has;
  try {
    has = set.has;
  } catch {
    return "INVALID";
  }
  if (typeof has !== "function") return "INVALID";
  let revoked = false;
  for (const k of keyIds) {
    let hit;
    try {
      hit = has.call(set, k);
    } catch {
      return "INVALID";
    }
    if (typeof hit !== "boolean") return "INVALID";
    if (hit) revoked = true;
  }
  return revoked ? "REVOKED" : "CLEAR";
}

// ../core/src/trust-anchor-registry.ts
var SEALED = "the trust-anchor registry is sealed";
var SealedMap = class {
  #m;
  #copy;
  constructor(from, copy = (v) => v) {
    this.#copy = copy;
    const m = new REG_NATIVE.MapCtor();
    for (const [k, v] of from) REG_NATIVE.mapSet(m, k, copy(v));
    this.#m = m;
    Object.freeze(this);
  }
  /**
   * The [key, value] pairs, read with the native forEach into a fresh array, each value passed through `#copy` as it is read: no
   * array or iterator that caller code could observe (a patched array iterator, for example) ever holds a stored value.
   */
  #pairs() {
    const out = [];
    const copy = this.#copy;
    REG_NATIVE.mapForEach(this.#m, (v, k) => {
      out[out.length] = [k, copy(v)];
    });
    return out;
  }
  /** The keys, read with the native forEach into a fresh array. */
  #keyList() {
    const out = [];
    REG_NATIVE.mapForEach(this.#m, (_v, k) => {
      out[out.length] = k;
    });
    return out;
  }
  get size() {
    return REG_NATIVE.mapSize(this.#m);
  }
  get(key) {
    const v = REG_NATIVE.mapGet(this.#m, key);
    return v === void 0 ? void 0 : this.#copy(v);
  }
  has(key) {
    return REG_NATIVE.mapHas(this.#m, key);
  }
  *keys() {
    for (const k of this.#keyList()) yield k;
  }
  *values() {
    for (const [, v] of this.#pairs()) yield v;
  }
  *entries() {
    for (const [k, v] of this.#pairs()) yield [k, v];
  }
  [Symbol.iterator]() {
    return this.entries();
  }
  forEach(cb, thisArg) {
    for (const [k, v] of this.entries()) cb.call(thisArg, v, k, this);
  }
  get [Symbol.toStringTag]() {
    return "SealedMap";
  }
  /**
   * CONTINUOUS-2 Phase 3 / CONTINUOUS-3 Phase 1 (C2-CHAIR-A): for a SealedMap of this module (brand: this class's private field), a
   * DETACHED copy of its contents: a new genuine Map, each value passed through this map's own value copy (`#copy`; for a bundle's key
   * map, fresh key bytes), built with native operations captured at load. The internal Map and its values never leave the module.
   * Else undefined. Runs no caller code.
   */
  static contentsOf(o) {
    if (typeof o !== "object" || o === null || !(#m in o)) return void 0;
    const src = o;
    const copy = src.#copy;
    const out = new REG_NATIVE.MapCtor();
    REG_NATIVE.mapForEach(src.#m, (v, k) => {
      REG_NATIVE.mapSet(out, k, copy(v));
    });
    return out;
  }
  set(_k, _v) {
    throw new TypeError(SEALED);
  }
  delete(_k) {
    throw new TypeError(SEALED);
  }
  clear() {
    throw new TypeError(SEALED);
  }
};
var SealedSet = class {
  #s;
  constructor(from) {
    const s = new REG_NATIVE.SetCtor();
    for (const v of from) REG_NATIVE.setAdd(s, v);
    this.#s = s;
    Object.freeze(this);
  }
  /** The members, read with the native forEach into a fresh array. */
  #members() {
    const out = [];
    REG_NATIVE.setForEach(this.#s, (v) => {
      out[out.length] = v;
    });
    return out;
  }
  get size() {
    return REG_NATIVE.setSize(this.#s);
  }
  has(value) {
    return REG_NATIVE.setHas(this.#s, value);
  }
  *keys() {
    for (const v of this.#members()) yield v;
  }
  *values() {
    for (const v of this.#members()) yield v;
  }
  *entries() {
    for (const v of this.#members()) yield [v, v];
  }
  [Symbol.iterator]() {
    return this.values();
  }
  forEach(cb, thisArg) {
    for (const v of this.#members()) cb.call(thisArg, v, v, this);
  }
  get [Symbol.toStringTag]() {
    return "SealedSet";
  }
  /**
   * CONTINUOUS-2 Phase 3 / CONTINUOUS-3 Phase 1 (C2-CHAIR-A): for a SealedSet of this module (brand: this class's private field), a
   * DETACHED copy of its contents (a new genuine Set built with native operations captured at load; the members are strings). The
   * internal Set never leaves the module. Else undefined. Runs no caller code.
   */
  static contentsOf(o) {
    if (typeof o !== "object" || o === null || !(#s in o)) return void 0;
    const out = new REG_NATIVE.SetCtor();
    REG_NATIVE.setForEach(o.#s, (v) => {
      REG_NATIVE.setAdd(out, v);
    });
    return out;
  }
  add(_v) {
    throw new TypeError(SEALED);
  }
  delete(_v) {
    throw new TypeError(SEALED);
  }
  clear() {
    throw new TypeError(SEALED);
  }
};
var REG_NATIVE = /* @__PURE__ */ (() => {
  const call = Function.prototype.call;
  const u = (f) => call.bind(f);
  const ta = Object.getPrototypeOf(Uint8Array.prototype);
  return Object.freeze({
    MapCtor: Map,
    SetCtor: Set,
    U8: Uint8Array,
    mapForEach: u(Map.prototype.forEach),
    mapSet: u(Map.prototype.set),
    setForEach: u(Set.prototype.forEach),
    setAdd: u(Set.prototype.add),
    mapGet: u(Map.prototype.get),
    mapHas: u(Map.prototype.has),
    mapSize: u(Object.getOwnPropertyDescriptor(Map.prototype, "size").get),
    setHas: u(Set.prototype.has),
    setSize: u(Object.getOwnPropertyDescriptor(Set.prototype, "size").get),
    taLength: u(Object.getOwnPropertyDescriptor(ta, "length").get),
    taSet: u(ta.set)
  });
})();
var SEALED_MAP_CONTENTS = /* @__PURE__ */ (() => SealedMap.contentsOf)();
var SEALED_SET_CONTENTS = /* @__PURE__ */ (() => SealedSet.contentsOf)();
function sealedMapContents(o) {
  return SEALED_MAP_CONTENTS(o);
}
function sealedSetContents(o) {
  return SEALED_SET_CONTENTS(o);
}

// ../core/src/identity-binding.ts
function readKeyIdOnce(k) {
  if (typeof k !== "object" || k === null) return k;
  const { issuerId, keyVersion } = k;
  return Object.freeze({ issuerId, keyVersion });
}
function copyBytesOnce(b) {
  return b instanceof Uint8Array ? new Uint8Array(b) : b;
}
function presentOnce(src, keys, copy) {
  const out = {};
  for (const k of keys) if (k in src) {
    const v = src[k];
    out[k] = copy === void 0 ? v : copy(k, v);
  }
  return Object.freeze(out);
}
var isObj = (v) => typeof v === "object" && v !== null;
function ownBytes(v) {
  return v instanceof Uint8Array ? Uint8Array.from(v) : v;
}
function copyArrayOnce(a, each) {
  if (!Array.isArray(a)) return a;
  const n = a.length;
  const out = [];
  for (let i = 0; i < n; i++) out.push(each(a[i]));
  return Object.freeze(out);
}
function copyKeyIdRecord(v) {
  if (!isObj(v)) return v;
  const { issuerId, keyVersion } = v;
  return Object.freeze({ issuerId, keyVersion });
}
var UnsupportedInputShapeError = class extends TypeError {
  field;
  constructor(field, message) {
    super(message);
    this.name = "UnsupportedInputShapeError";
    this.field = field;
  }
};
var NATIVE = /* @__PURE__ */ (() => {
  const call = Function.prototype.call;
  const u = (f) => call.bind(f);
  return Object.freeze({
    mapSize: u(Object.getOwnPropertyDescriptor(Map.prototype, "size").get),
    mapForEach: u(Map.prototype.forEach),
    mapGet: u(Map.prototype.get),
    mapSet: u(Map.prototype.set),
    setSize: u(Object.getOwnPropertyDescriptor(Set.prototype, "size").get),
    setForEach: u(Set.prototype.forEach),
    setAdd: u(Set.prototype.add),
    hasOwn: u(Object.prototype.hasOwnProperty),
    getProto: Object.getPrototypeOf,
    ownKeys: Reflect.ownKeys,
    getOwnDesc: Object.getOwnPropertyDescriptor,
    objectProto: Object.prototype,
    clone: typeof globalThis.structuredClone === "function" ? globalThis.structuredClone : void 0
  });
})();
var MAP_SIZE = (m) => NATIVE.mapSize(m);
var MAP_FOR_EACH = (m, cb) => NATIVE.mapForEach(m, cb);
var MAP_SET = (m, k, v) => NATIVE.mapSet(m, k, v);
var SET_SIZE = (s) => NATIVE.setSize(s);
var SET_FOR_EACH = (s, cb) => NATIVE.setForEach(s, cb);
var SET_ADD = (s, v) => NATIVE.setAdd(s, v);
var HAS_OWN = (o, k) => NATIVE.hasOwn(o, k);
function isGenuineMap(o) {
  try {
    MAP_SIZE(o);
    return true;
  } catch {
    return false;
  }
}
function isGenuineSet(o) {
  try {
    SET_SIZE(o);
    return true;
  } catch {
    return false;
  }
}
function isValidatedOrdinaryData(o) {
  const CLONE = NATIVE.clone;
  if (CLONE === void 0) return false;
  try {
    const p = NATIVE.getProto(o);
    if (p !== NATIVE.objectProto && p !== null) return false;
    for (const k of NATIVE.ownKeys(o)) {
      const d = NATIVE.getOwnDesc(o, k);
      if (d === void 0 || !HAS_OWN(d, "value")) return false;
      const v = d.value;
      if (typeof v === "object" && v !== null || typeof v === "function") return false;
    }
    CLONE(o);
    return true;
  } catch {
    return false;
  }
}
function copyMapOnce(m, value, field) {
  if (!isObj(m)) return m;
  const inner = isGenuineMap(m) ? m : sealedMapContents(m);
  if (inner !== void 0) {
    const out = /* @__PURE__ */ new Map();
    MAP_FOR_EACH(inner, (v, k) => {
      MAP_SET(out, k, value(v));
    });
    return out;
  }
  if (isValidatedOrdinaryData(m)) return /* @__PURE__ */ new Map();
  throw new UnsupportedInputShapeError(field, `${field}: unsupported container shape (not a genuine Map, not a validated ordinary data object); refused`);
}
var INVALID_REVOCATION_SET = /* @__PURE__ */ Object.freeze(/* @__PURE__ */ Object.create(null));
function classifyRevocationSetNoThrow(s) {
  if (s === void 0) return void 0;
  if (!isObj(s)) return INVALID_REVOCATION_SET;
  let inner;
  try {
    inner = isGenuineSet(s) ? s : sealedSetContents(s);
  } catch {
    return INVALID_REVOCATION_SET;
  }
  if (inner === void 0) return INVALID_REVOCATION_SET;
  const out = /* @__PURE__ */ new Set();
  SET_FOR_EACH(inner, (v) => {
    SET_ADD(out, v);
  });
  return out;
}
var BUNDLE_KEYS = /* @__PURE__ */ Object.freeze(["bundleVersion", "authorizedIssuers", "publicKeysByKeyId", "revokedKeyIds", "signatureScheme", "envelope", "serialization", "hash"]);
function snapshotTrustAnchorBundle(b) {
  if (typeof b !== "object" || b === null) return b;
  return presentOnce(b, BUNDLE_KEYS, (k, v) => k === "authorizedIssuers" ? copyArrayOnce(v, copyKeyIdRecord) : k === "publicKeysByKeyId" ? copyMapOnce(v, ownBytes, "trustAnchorBundle.publicKeysByKeyId") : k === "revokedKeyIds" ? isObj(v) ? classifyRevocationSetNoThrow(v) : v : v);
}
var CONTEXT_KEYS = /* @__PURE__ */ Object.freeze([
  "currentTimestamp",
  "coseTagPolicy",
  "replayConsumption",
  "lastSeenCounterByKeyId",
  "lastSeenTimestampByKeyId",
  "replayTracker",
  "replayMode",
  "chainMode",
  "trustedPrevChainHeadHash",
  "mlDsaVerifier"
]);
function snapshotVerificationContext(c) {
  if (typeof c !== "object" || c === null) return c;
  return presentOnce(c, CONTEXT_KEYS, (k, v) => k === "lastSeenCounterByKeyId" || k === "lastSeenTimestampByKeyId" ? copyMapOnce(v, (x) => x, `verificationContext.${k}`) : k === "trustedPrevChainHeadHash" ? ownBytes(v) : v);
}

// ../core/src/verifier.ts
var AXIS_KEYS = [
  "cryptographic",
  "semantic",
  "authorization",
  "temporal",
  "revocation",
  "replay",
  "chain"
];
function emptyPass() {
  return {
    cryptographic: true,
    semantic: true,
    authorization: true,
    temporal: true,
    revocation: true,
    replay: true,
    chain: true
  };
}
function emitError(errors, axis, code, message) {
  errors.push({ axis, code, message });
}
function axisPasses(value) {
  return value === true || value === "not_evaluated";
}
function buildResult(acc, errors) {
  const axes = {
    cryptographic: acc.cryptographic,
    semantic: acc.semantic,
    authorization: acc.authorization,
    temporal: acc.temporal,
    revocation: acc.revocation,
    replay: acc.replay,
    chain: acc.chain
  };
  const composite = axes.cryptographic && axes.semantic && axes.authorization && axes.temporal && axes.revocation && axisPasses(axes.replay) && axisPasses(axes.chain);
  return { axes, composite, perAxisErrors: errors };
}
function parseEnvelope(attestationBytes) {
  return parseCoseSign1(attestationBytes);
}
function evaluateCryptographicAxis(envelope, publicKey, mlDsaVerifier) {
  const sigStructure = buildSigStructure(envelope.protectedHeaders, envelope.payload);
  const alg = receiptAlg(envelope);
  if (alg !== null && isMlDsaAlg(alg)) {
    const size = ML_DSA_SIZES.get(alg);
    if (mlDsaVerifier === void 0) return false;
    if (publicKey.length !== size.publicKey || envelope.signature.length !== size.signature) return false;
    try {
      return mlDsaVerifier(alg, publicKey, sigStructure, envelope.signature) === true;
    } catch {
      return false;
    }
  }
  if (alg !== null && isEcdsaP256Alg(alg)) {
    return p256Verify(sigStructure, envelope.signature, publicKey);
  }
  return ed25519Verify(sigStructure, envelope.signature, publicKey);
}
function receiptAlg(envelope) {
  try {
    return parseProtectedHeaders(envelope.protectedHeaders).alg;
  } catch {
    return null;
  }
}
function algName(alg) {
  if (alg === ES256_ALG) return "ES256";
  if (alg === ESP256_ALG) return "ESP256";
  if (alg !== null && isMlDsaAlg(alg)) return ML_DSA_SIZES.get(alg).name;
  return "Ed25519";
}
function evaluateAuthorizationAxis(envelope, bundle) {
  try {
    const headers = parseProtectedHeaders(envelope.protectedHeaders);
    if (headers.bundleVersion !== bundle.bundleVersion) return false;
    const keyId = { issuerId: headers.issuerId, keyVersion: headers.keyVersion };
    const keyIdStr = serializeKeyId(keyId);
    void keyIdStr;
    return bundle.authorizedIssuers.some(
      (k) => k.issuerId === keyId.issuerId && k.keyVersion === keyId.keyVersion
    );
  } catch {
    return false;
  }
}
var RFC3339_UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/;
function evaluateTemporalAxis(envelope, context) {
  try {
    const headers = parseProtectedHeaders(envelope.protectedHeaders);
    if (!RFC3339_UTC_RE.test(headers.timestamp)) return false;
    const parsedTs = Date.parse(headers.timestamp);
    if (Number.isNaN(parsedTs)) return false;
    if (headers.counter < 0n) return false;
    if (context !== void 0) {
      const keyIdStr = serializeKeyId({
        issuerId: headers.issuerId,
        keyVersion: headers.keyVersion
      });
      const lastSeenCounter = context.lastSeenCounterByKeyId?.get(keyIdStr);
      if (lastSeenCounter !== void 0 && headers.counter <= lastSeenCounter) {
        return false;
      }
      const lastSeenTimestamp = context.lastSeenTimestampByKeyId?.get(keyIdStr);
      if (lastSeenTimestamp !== void 0) {
        const lastParsed = Date.parse(lastSeenTimestamp);
        if (!Number.isNaN(lastParsed) && parsedTs < lastParsed) {
          return false;
        }
      }
    }
    return true;
  } catch {
    return false;
  }
}
function evaluateRevocationAxis(envelope, bundle) {
  try {
    const headers = parseProtectedHeaders(envelope.protectedHeaders);
    const keyIdStr = serializeKeyId({
      issuerId: headers.issuerId,
      keyVersion: headers.keyVersion
    });
    return lookupRevocation(bundle.revokedKeyIds, [keyIdStr]) === "CLEAR";
  } catch {
    return false;
  }
}
function evalCryptographicAxis(envelope, signerKeyId, bundle, errors, mlDsaVerifier) {
  const signerKeyStr = serializeKeyId(signerKeyId);
  const publicKey = bundle.publicKeysByKeyId === void 0 ? void 0 : bundle.publicKeysByKeyId.get(signerKeyStr);
  if (publicKey === void 0) {
    emitError(
      errors,
      "cryptographic",
      "PUBLIC_KEY_NOT_RESOLVED",
      `no public key bound for ${signerKeyStr} in trust anchor bundle`
    );
    return false;
  }
  const alg = receiptAlg(envelope);
  if (alg !== null && isMlDsaAlg(alg) && mlDsaVerifier === void 0) {
    emitError(
      errors,
      "cryptographic",
      "ML_DSA_VERIFIER_NOT_SUPPLIED",
      `${algName(alg)} receipt but no mlDsaVerifier in VerificationContext; this package holds no ML-DSA implementation`
    );
    return false;
  }
  const ok = evaluateCryptographicAxis(envelope, publicKey, mlDsaVerifier);
  if (!ok) {
    emitError(errors, "cryptographic", "SIGNATURE_INVALID", `${algName(alg)} verification failed`);
    return false;
  }
  return true;
}
function evalSemanticAxis(envelope, signerKeyId, errors) {
  let headers = null;
  try {
    headers = parseProtectedHeaders(envelope.protectedHeaders);
  } catch (err2) {
    const reason = err2 instanceof Error ? err2.message : String(err2);
    emitError(errors, "semantic", "PROTECTED_HEADERS_PARSE_FAILED", reason);
    return false;
  }
  let ok = true;
  if (!SINGLE_SIGNER_RECEIPT_ALGS.includes(headers.alg)) {
    emitError(
      errors,
      "semantic",
      "PROTECTED_HEADERS_INVALID",
      `alg=${String(headers.alg)} not EdDSA (-8), ES256 (-7), ESP256 (-9) or ML-DSA-44/65/87 (-48/-49/-50)`
    );
    ok = false;
  }
  if (headers.nonce.length !== 16) {
    emitError(
      errors,
      "semantic",
      "PROTECTED_HEADERS_INVALID",
      `nonce length ${String(headers.nonce.length)} \u2260 16`
    );
    ok = false;
  }
  if (headers.issuerId.length === 0) {
    emitError(errors, "semantic", "PROTECTED_HEADERS_INVALID", "issuer_id is empty");
    ok = false;
  }
  if (headers.keyVersion < 0) {
    emitError(errors, "semantic", "PROTECTED_HEADERS_INVALID", "key_version is negative");
    ok = false;
  }
  if (headers.bundleVersion < 0) {
    emitError(errors, "semantic", "PROTECTED_HEADERS_INVALID", "bundle_version is negative");
    ok = false;
  }
  if (headers.issuerId !== signerKeyId.issuerId || headers.keyVersion !== signerKeyId.keyVersion) {
    emitError(
      errors,
      "semantic",
      "KEY_ID_MISMATCH",
      `protected headers (${headers.issuerId}, ${String(headers.keyVersion)}) differ from signerKeyId (${signerKeyId.issuerId}, ${String(signerKeyId.keyVersion)})`
    );
    ok = false;
  }
  return ok;
}
function evalAuthorizationAxis(envelope, bundle, errors) {
  const ok = evaluateAuthorizationAxis(envelope, bundle);
  if (!ok) {
    emitError(
      errors,
      "authorization",
      "ISSUER_NOT_AUTHORIZED",
      "(issuer_id, key_version) not in trust anchor bundle or bundle_version mismatch"
    );
    return false;
  }
  return true;
}
function evalTemporalAxis(envelope, context, errors) {
  const ok = evaluateTemporalAxis(envelope, context);
  if (!ok) {
    emitError(
      errors,
      "temporal",
      "TEMPORAL_AXIS_FAILED",
      "timestamp/counter validation failed (format error, regression, or replay)"
    );
    return false;
  }
  return true;
}
function revocationLookupFails(envelope, bundle) {
  let keyIdStr;
  try {
    const headers = parseProtectedHeaders(envelope.protectedHeaders);
    keyIdStr = serializeKeyId({ issuerId: headers.issuerId, keyVersion: headers.keyVersion });
  } catch {
    return false;
  }
  return lookupRevocation(bundle.revokedKeyIds, [keyIdStr]) === "INVALID";
}
function evalRevocationAxis(envelope, bundle, errors) {
  const ok = evaluateRevocationAxis(envelope, bundle);
  if (!ok) {
    if (bundle.revokedKeyIds === void 0) {
      emitError(
        errors,
        "revocation",
        "REVOCATION_EVIDENCE_MISSING",
        "trust anchor bundle carries no revocation set; missing revocation evidence cannot confirm the axis"
      );
      return false;
    }
    if (lookupRevocation(bundle.revokedKeyIds, []) === "INVALID" || revocationLookupFails(envelope, bundle)) {
      emitError(
        errors,
        "revocation",
        "REVOCATION_EVIDENCE_INVALID",
        "trust anchor bundle's revocation set is not a usable set (wrong shape, or its lookup failed); invalid revocation evidence cannot confirm the axis"
      );
      return false;
    }
    emitError(
      errors,
      "revocation",
      "KEY_REVOKED",
      "(issuer_id, key_version) present in trust anchor revocation set"
    );
    return false;
  }
  return true;
}
function defaultReplayMode(context) {
  const m = context?.replayMode;
  if (m === void 0 || m === null) return "legacy";
  return m === "strict" || m === "inspect" || m === "legacy" ? m : "strict";
}
function evalReplayAxis(envelope, preReplayPasses, context, errors) {
  const mode = defaultReplayMode(context);
  if (!preReplayPasses.cryptographic || !preReplayPasses.semantic) {
    return "not_evaluated";
  }
  if ((context?.replayConsumption ?? "after-all-local-axes") === "after-all-local-axes" && (preReplayPasses.authorization === false || preReplayPasses.temporal === false || preReplayPasses.revocation === false)) {
    return "not_evaluated";
  }
  let headers;
  try {
    headers = parseProtectedHeaders(envelope.protectedHeaders);
  } catch (err2) {
    const reason = err2 instanceof Error ? err2.message : String(err2);
    emitError(errors, "replay", "PROTECTED_HEADERS_PARSE_FAILED", reason);
    return false;
  }
  if (headers.streamId === void 0) {
    if (mode === "strict") {
      emitError(
        errors,
        "replay",
        "LEGACY_STREAM_ID_MISSING",
        "receipt has no stream_id; legacy receipts cannot be replay-tracked under strict mode"
      );
      return false;
    }
    emitError(
      errors,
      "replay",
      "LEGACY_STREAM_ID_MISSING",
      "receipt has no stream_id; replay axis not evaluated (legacy / inspect mode)"
    );
    return "not_evaluated";
  }
  if (context?.replayTracker === void 0) {
    if (mode === "strict") {
      emitError(
        errors,
        "replay",
        "REPLAY_TRACKER_UNAVAILABLE",
        "no replay tracker supplied in VerificationContext under strict mode"
      );
      return false;
    }
    if (context?.replayMode === "legacy") {
      emitError(
        errors,
        "replay",
        "REPLAY_TRACKER_UNAVAILABLE",
        "explicit replayMode legacy cannot accept a receipt that carries stream_id without a replay tracker (S8-28)"
      );
      return false;
    }
    emitError(
      errors,
      "replay",
      "REPLAY_TRACKER_UNAVAILABLE",
      "no replay tracker supplied in VerificationContext; replay axis not evaluated"
    );
    return "not_evaluated";
  }
  const scope = {
    issuerKeyId: { issuerId: headers.issuerId, keyVersion: headers.keyVersion },
    streamId: headers.streamId
  };
  let verdict;
  try {
    verdict = context.replayTracker.recordReplayAttempt(scope, headers.nonce, headers.counter);
  } catch (err2) {
    emitError(
      errors,
      "replay",
      "REPLAY_TRACKER_UNAVAILABLE",
      `replay tracker failed: ${err2 instanceof Error ? err2.message : String(err2)}`
    );
    return false;
  }
  if (verdict.accepted) {
    return true;
  }
  emitError(errors, "replay", verdict.reason, replayMessage(verdict.reason));
  return false;
}
function replayMessage(code) {
  switch (code) {
    case "NONCE_REPLAYED":
      return "nonce already consumed in this (issuerKeyId, streamId) scope";
    case "COUNTER_ROLLBACK":
      return "counter is lower than the highest accepted counter in this scope";
    case "REPLAY_TRACKER_UNAVAILABLE":
      return "replay tracker reported unavailable";
    default:
      return `replay tracker rejected with code ${code}`;
  }
}
function defaultChainMode(context) {
  return context?.chainMode ?? "legacy";
}
function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}
function evalChainAxis(envelope, preChainPasses, context, errors) {
  const mode = defaultChainMode(context);
  if (!preChainPasses.cryptographic || !preChainPasses.semantic) {
    return "not_evaluated";
  }
  if (mode === "legacy" || mode === "sequence") {
    return "not_evaluated";
  }
  let headers;
  try {
    headers = parseProtectedHeaders(envelope.protectedHeaders);
  } catch (err2) {
    const reason = err2 instanceof Error ? err2.message : String(err2);
    emitError(errors, "chain", "PROTECTED_HEADERS_PARSE_FAILED", reason);
    return false;
  }
  const receiptIsGenesisShaped = headers.prevHash === void 0 || headers.prevHash === null;
  if (mode === "genesis") {
    if (receiptIsGenesisShaped) {
      return true;
    }
    emitError(
      errors,
      "chain",
      "ORPHAN_RECEIPT",
      "receipt carries a concrete prev_hash but no predecessor context (genesis mode)"
    );
    return false;
  }
  const trusted = context?.trustedPrevChainHeadHash;
  const trustedIsGenesisShaped = trusted === void 0 || trusted === null;
  if (trustedIsGenesisShaped && receiptIsGenesisShaped) {
    return true;
  }
  if (trustedIsGenesisShaped && !receiptIsGenesisShaped) {
    emitError(
      errors,
      "chain",
      "ORPHAN_RECEIPT",
      "receipt carries a concrete prev_hash but caller supplied no trustedPrevChainHeadHash"
    );
    return false;
  }
  if (!trustedIsGenesisShaped && receiptIsGenesisShaped) {
    emitError(
      errors,
      "chain",
      "CHAIN_BROKEN",
      "caller supplied a trustedPrevChainHeadHash but receipt is genesis-shaped (no prev_hash)"
    );
    return false;
  }
  if (!bytesEqual(trusted, headers.prevHash)) {
    emitError(
      errors,
      "chain",
      "PREV_HASH_MISMATCH",
      "receipt prev_hash does not match caller-supplied trustedPrevChainHeadHash"
    );
    return false;
  }
  return true;
}
function verifyAttestation(attestationBytes, signerKeyId, trustAnchorBundle, context) {
  attestationBytes = copyBytesOnce(attestationBytes);
  signerKeyId = readKeyIdOnce(signerKeyId);
  trustAnchorBundle = snapshotTrustAnchorBundle(trustAnchorBundle);
  context = snapshotVerificationContext(context);
  const acc = emptyPass();
  const errors = [];
  let envelope = null;
  let parseReason = null;
  try {
    envelope = parseCoseSign1(attestationBytes, { tagPolicy: context?.coseTagPolicy ?? "untagged-only" });
  } catch (err2) {
    parseReason = err2 instanceof CoseSign1ParseError ? err2.message : err2 instanceof Error ? err2.message : String(err2);
  }
  if (envelope === null) {
    const reason = parseReason ?? "envelope parse failed";
    for (const axis of AXIS_KEYS) {
      if (axis === "replay") {
        acc.replay = false;
      } else if (axis === "chain") {
        acc.chain = false;
      } else {
        acc[axis] = false;
      }
      emitError(errors, axis, "ENVELOPE_PARSE_FAILED", reason);
    }
    return buildResult(acc, errors);
  }
  acc.cryptographic = evalCryptographicAxis(envelope, signerKeyId, trustAnchorBundle, errors, context?.mlDsaVerifier);
  acc.semantic = evalSemanticAxis(envelope, signerKeyId, errors);
  acc.authorization = evalAuthorizationAxis(envelope, trustAnchorBundle, errors);
  acc.temporal = evalTemporalAxis(envelope, context, errors);
  acc.revocation = evalRevocationAxis(envelope, trustAnchorBundle, errors);
  acc.replay = evalReplayAxis(
    envelope,
    {
      cryptographic: acc.cryptographic,
      semantic: acc.semantic,
      authorization: acc.authorization,
      temporal: acc.temporal,
      revocation: acc.revocation
    },
    context,
    errors
  );
  acc.chain = evalChainAxis(
    envelope,
    { cryptographic: acc.cryptographic, semantic: acc.semantic },
    context,
    errors
  );
  return buildResult(acc, errors);
}

// ../core/src/issuer.ts
function issueAttestationWith(build2, input) {
  if (input.secretKey.length !== 32) {
    throw new IssuanceError(`secretKey must be 32 bytes; got ${String(input.secretKey.length)}`);
  }
  if (input.publicKey.length !== 32) {
    throw new IssuanceError(`publicKey must be 32 bytes; got ${String(input.publicKey.length)}`);
  }
  if (input.nonce.length !== 16) {
    throw new IssuanceError(`nonce must be 16 bytes; got ${String(input.nonce.length)}`);
  }
  if (input.counter < 0n) {
    throw new IssuanceError("counter must be non-negative");
  }
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/.test(input.timestamp)) {
    throw new IssuanceError(`timestamp must be RFC3339 UTC with 'Z' suffix; got '${input.timestamp}'`);
  }
  requireVersion("keyVersion", input.keyVersion, IssuanceError);
  requireVersion("bundleVersion", input.bundleVersion, IssuanceError);
  if (input.streamId !== void 0 && input.streamId.length === 0) {
    throw new IssuanceError("streamId must be a non-empty text string when supplied");
  }
  if (input.receiptKind !== void 0 && input.receiptKind.length === 0) {
    throw new IssuanceError("receiptKind must be a non-empty text string when supplied");
  }
  if (input.prevHash !== void 0 && input.prevHash !== null && input.prevHash.length !== 32) {
    throw new IssuanceError(
      `prevHash must be 32 bytes when supplied as a byte string; got ${String(input.prevHash.length)}`
    );
  }
  const protectedBytes = build2({
    alg: EDDSA_ALG,
    issuerId: input.issuerId,
    keyVersion: input.keyVersion,
    nonce: input.nonce,
    counter: input.counter,
    timestamp: input.timestamp,
    bundleVersion: input.bundleVersion,
    streamId: input.streamId,
    receiptKind: input.receiptKind,
    prevHash: input.prevHash
  });
  const sigStructure = buildSigStructure(protectedBytes, input.payload);
  const signature = ed25519Sign(sigStructure, input.secretKey);
  return buildCoseSign1(protectedBytes, input.payload, signature, input.emitTag18 === true ? { emitTag18: true } : void 0);
}
function issueEs256AttestationWith(build2, input) {
  const alg = input.alg ?? ES256_ALG;
  if (!isEcdsaP256Alg(alg)) {
    throw new IssuanceError(`alg must be ES256 (-7) or ESP256 (-9); got ${String(alg)}`);
  }
  if (!p256IsValidPublicKey(input.publicKey)) {
    throw new IssuanceError("publicKey must be a 65-byte uncompressed P-256 point (0x04 || X || Y) on the curve");
  }
  if (input.nonce.length !== 16) {
    throw new IssuanceError(`nonce must be 16 bytes; got ${String(input.nonce.length)}`);
  }
  if (input.counter < 0n) {
    throw new IssuanceError("counter must be non-negative");
  }
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/.test(input.timestamp)) {
    throw new IssuanceError(`timestamp must be RFC3339 UTC with 'Z' suffix; got '${input.timestamp}'`);
  }
  requireVersion("keyVersion", input.keyVersion, IssuanceError);
  requireVersion("bundleVersion", input.bundleVersion, IssuanceError);
  if (input.streamId !== void 0 && input.streamId.length === 0) {
    throw new IssuanceError("streamId must be a non-empty text string when supplied");
  }
  if (input.receiptKind !== void 0 && input.receiptKind.length === 0) {
    throw new IssuanceError("receiptKind must be a non-empty text string when supplied");
  }
  if (input.prevHash !== void 0 && input.prevHash !== null && input.prevHash.length !== 32) {
    throw new IssuanceError(
      `prevHash must be 32 bytes when supplied as a byte string; got ${String(input.prevHash.length)}`
    );
  }
  const protectedBytes = build2({
    alg,
    issuerId: input.issuerId,
    keyVersion: input.keyVersion,
    nonce: input.nonce,
    counter: input.counter,
    timestamp: input.timestamp,
    bundleVersion: input.bundleVersion,
    streamId: input.streamId,
    receiptKind: input.receiptKind,
    prevHash: input.prevHash
  });
  const sigStructure = buildSigStructure(protectedBytes, input.payload);
  const signature = input.sign(sigStructure);
  if (!(signature instanceof Uint8Array) || signature.length !== 64) {
    throw new IssuanceError("sign() must return a 64-byte raw r||s signature");
  }
  if (!p256Verify(sigStructure, signature, input.publicKey)) {
    throw new IssuanceError("signature returned by sign() does not verify under publicKey; no receipt issued");
  }
  return buildCoseSign1(protectedBytes, input.payload, signature, input.emitTag18 === true ? { emitTag18: true } : void 0);
}
function validateSignerKeyMaterial(signer, label) {
  if (signer.secretKey.length !== 32) {
    throw new IssuanceError(`${label} secretKey must be 32 bytes; got ${String(signer.secretKey.length)}`);
  }
  if (signer.publicKey.length !== 32) {
    throw new IssuanceError(`${label} publicKey must be 32 bytes; got ${String(signer.publicKey.length)}`);
  }
  if (signer.issuerId.length === 0) {
    throw new IssuanceError(`${label} issuerId must be a non-empty text string`);
  }
  requireVersion(`${label} keyVersion`, signer.keyVersion, IssuanceError);
}
function cosignAttestationUnchecked(envelopeBytes, cosigner) {
  validateSignerKeyMaterial(cosigner, "cosigner");
  let envelope;
  try {
    envelope = parseCoseSign(envelopeBytes);
  } catch (err2) {
    if (err2 instanceof CoseSignParseError) {
      throw new IssuanceError(`cosign target is not a COSE_Sign envelope: ${err2.message}`);
    }
    throw err2;
  }
  const seen = /* @__PURE__ */ new Set();
  for (const sig of envelope.signatures) {
    const sp = parseSignerProtectedHeaders(sig.signProtectedHeaders);
    seen.add(`${sp.issuerId}:${String(sp.keyVersion)}`);
  }
  const newKey = `${cosigner.issuerId}:${String(cosigner.keyVersion)}`;
  if (seen.has(newKey)) {
    throw new IssuanceError(`signer ${newKey} already present in envelope; cosign would duplicate`);
  }
  parseProtectedHeaders(envelope.bodyProtectedHeaders);
  const signProtectedBytes = buildSignerProtectedHeadersBytes({
    alg: EDDSA_ALG,
    issuerId: cosigner.issuerId,
    keyVersion: cosigner.keyVersion
  });
  const sigStructure = buildMultiSignerSigStructure(
    envelope.bodyProtectedHeaders,
    signProtectedBytes,
    envelope.payload
  );
  const signature = ed25519Sign(sigStructure, cosigner.secretKey);
  const newBlock = {
    signProtectedHeaders: signProtectedBytes,
    signUnprotectedHeaders: /* @__PURE__ */ new Map(),
    signature
  };
  const allSignatures = [...envelope.signatures, newBlock];
  return buildCoseSign(envelope.bodyProtectedHeaders, envelope.payload, allSignatures);
}
function validateMixedSigner(s, label) {
  if (typeof s.issuerId !== "string" || s.issuerId.length === 0) {
    throw new IssuanceError(`${label} issuerId must be a non-empty text string`);
  }
  requireVersion(`${label} keyVersion`, s.keyVersion, IssuanceError);
  if (s.kind === "ed25519") {
    if (s.secretKey.length !== 32) {
      throw new IssuanceError(`${label} secretKey must be 32 bytes; got ${String(s.secretKey.length)}`);
    }
    if (s.publicKey.length !== 32) {
      throw new IssuanceError(`${label} publicKey must be 32 bytes; got ${String(s.publicKey.length)}`);
    }
    return EDDSA_ALG;
  }
  if (s.kind === "p256") {
    const alg = s.alg ?? ES256_ALG;
    if (!isEcdsaP256Alg(alg)) {
      throw new IssuanceError(`${label} alg must be ES256 (-7) or ESP256 (-9); got ${String(alg)}`);
    }
    if (!p256IsValidPublicKey(s.publicKey)) {
      throw new IssuanceError(`${label} publicKey must be a 65-byte uncompressed P-256 point (0x04 || X || Y) on the curve`);
    }
    if (typeof s.sign !== "function") {
      throw new IssuanceError(`${label} sign must be a function`);
    }
    return alg;
  }
  throw new IssuanceError(`${label} kind must be "ed25519" or "p256"`);
}
function signMixed(s, sigStructure, label) {
  if (s.kind === "ed25519") return ed25519Sign(sigStructure, s.secretKey);
  const signature = s.sign(sigStructure);
  if (!(signature instanceof Uint8Array) || signature.length !== 64) {
    throw new IssuanceError(`${label} sign() must return a 64-byte raw r||s signature`);
  }
  if (!p256Verify(sigStructure, signature, s.publicKey)) {
    throw new IssuanceError(`${label} signature returned by sign() does not verify under its publicKey; no receipt issued`);
  }
  return signature;
}
function cosignMixedAttestationUnchecked(envelopeBytes, cosigner) {
  const alg = validateMixedSigner(cosigner, "cosigner");
  let envelope;
  try {
    envelope = parseCoseSign(envelopeBytes);
  } catch (err2) {
    if (err2 instanceof CoseSignParseError) {
      throw new IssuanceError(`cosign target is not a COSE_Sign envelope: ${err2.message}`);
    }
    throw err2;
  }
  const seen = /* @__PURE__ */ new Set();
  for (const sig of envelope.signatures) {
    const sp = parseSignerProtectedHeaders(sig.signProtectedHeaders);
    seen.add(`${sp.issuerId}:${String(sp.keyVersion)}`);
  }
  const newKey = `${cosigner.issuerId}:${String(cosigner.keyVersion)}`;
  if (seen.has(newKey)) {
    throw new IssuanceError(`signer ${newKey} already present in envelope; cosign would duplicate`);
  }
  parseProtectedHeaders(envelope.bodyProtectedHeaders);
  const signProtectedBytes = buildSignerProtectedHeadersBytes({ alg, issuerId: cosigner.issuerId, keyVersion: cosigner.keyVersion });
  const sigStructure = buildMultiSignerSigStructure(envelope.bodyProtectedHeaders, signProtectedBytes, envelope.payload);
  const newBlock = {
    signProtectedHeaders: signProtectedBytes,
    signUnprotectedHeaders: /* @__PURE__ */ new Map(),
    signature: signMixed(cosigner, sigStructure, "cosigner")
  };
  return buildCoseSign(envelope.bodyProtectedHeaders, envelope.payload, [...envelope.signatures, newBlock]);
}
function issueAttestationWithSecretKeyCleanup(input) {
  try {
    return issueAttestation(input);
  } finally {
    zeroizeSecretKey(input.secretKey);
  }
}
function cosignAttestationWithSecretKeyCleanup(envelopeBytes, cosigner) {
  try {
    return cosignAttestation(envelopeBytes, cosigner);
  } finally {
    zeroizeSecretKey(cosigner.secretKey);
  }
}
function requireStreamId(input) {
  if (typeof input.streamId !== "string" || input.streamId.trim().length === 0) {
    throw new IssuanceError("streamId is required on every new receipt (S8-28): it names the sequence this receipt belongs to; there is no default and nothing was signed");
  }
}
function requireBodyStreamId(envelopeBytes) {
  let streamId;
  try {
    streamId = parseProtectedHeaders(parseCoseSign(envelopeBytes).bodyProtectedHeaders).streamId;
  } catch {
    return;
  }
  if (typeof streamId !== "string" || streamId.trim().length === 0) {
    throw new IssuanceError("the body carries no stream ID: cosign keeps the body's stream ID and cannot add one (S8-28); issue the body with a streamId; nothing was signed");
  }
}
function issueAttestation(input) {
  requireStreamId(input);
  return issueAttestationWith(buildProtectedHeadersBytes, input);
}
function issueEs256Attestation(input) {
  requireStreamId(input);
  return issueEs256AttestationWith(buildProtectedHeadersBytes, input);
}
function cosignAttestation(envelopeBytes, cosigner) {
  requireBodyStreamId(envelopeBytes);
  return cosignAttestationUnchecked(envelopeBytes, cosigner);
}
function cosignMixedAttestation(envelopeBytes, cosigner) {
  requireBodyStreamId(envelopeBytes);
  return cosignMixedAttestationUnchecked(envelopeBytes, cosigner);
}

// ../core/src/replay-tracker-seal.ts
var I2 = /* @__PURE__ */ (() => {
  const call = Function.prototype.call;
  return Object.freeze({
    freeze: Object.freeze,
    create: Object.create,
    define: Object.defineProperty,
    // uncurried: bound at load, so a later edit of WeakMap.prototype cannot redirect them
    wmGet: call.bind(WeakMap.prototype.get),
    wmSet: call.bind(WeakMap.prototype.set)
  });
})();
function weakMapSet(m, k, v) {
  I2.wmSet(m, k, v);
}
function trackerPrototype(tag) {
  const proto = I2.create(Object.prototype);
  I2.define(proto, Symbol.toStringTag, { value: tag, writable: false, enumerable: false, configurable: false });
  return I2.freeze(proto);
}
function sealReplayTracker(proto, fn) {
  const t = I2.create(proto);
  I2.define(t, "recordReplayAttempt", { value: fn, writable: false, enumerable: true, configurable: false });
  return I2.freeze(t);
}

// ../core/src/replay-tracker.ts
function serializeReplayScope(scope) {
  return `${serializeKeyId(scope.issuerKeyId)}|${scope.streamId}`;
}
function encodeReplayScope(scope) {
  const issuerId = scope.issuerKeyId.issuerId;
  const streamId = scope.streamId;
  return `${String(issuerId.length)}:${issuerId}|${String(scope.issuerKeyId.keyVersion)}|${String(streamId.length)}:${streamId}`;
}

// ../core/src/es256-node.ts
import { createECDH, createPrivateKey, sign as nodeSign } from "node:crypto";
function build(privateScalar, publicKey) {
  const x = Buffer.from(publicKey.subarray(1, 33)).toString("base64url");
  const y = Buffer.from(publicKey.subarray(33, 65)).toString("base64url");
  const d = Buffer.from(privateScalar).toString("base64url");
  const key = createPrivateKey({ key: { kty: "EC", crv: "P-256", x, y, d }, format: "jwk" });
  return {
    privateScalar,
    publicKey,
    sign: (message) => new Uint8Array(nodeSign("sha256", message, { key, dsaEncoding: "ieee-p1363" }))
  };
}
function es256KeyPairFromPrivateScalar(privateScalar) {
  if (privateScalar.length !== 32) {
    throw new Error(`ES256 private scalar must be 32 bytes; got ${String(privateScalar.length)}`);
  }
  const ecdh = createECDH("prime256v1");
  ecdh.setPrivateKey(Buffer.from(privateScalar));
  const publicKey = new Uint8Array(ecdh.getPublicKey(null, "uncompressed"));
  return build(privateScalar, publicKey);
}

// src/util/args.ts
var ArgsError = class extends Error {
  constructor(message) {
    super(message);
    this.name = "ArgsError";
  }
};
function parseArgs(argv, specs) {
  const byName = /* @__PURE__ */ new Map();
  for (const s of specs) {
    byName.set(s.name, s);
    if (s.alias !== void 0) byName.set(s.alias, s);
  }
  const positional = [];
  const flags = /* @__PURE__ */ new Map();
  let i = 0;
  while (i < argv.length) {
    const arg = argv[i];
    if (arg === "--") {
      for (let j = i + 1; j < argv.length; j++) positional.push(argv[j]);
      break;
    }
    if (arg.startsWith("-")) {
      const spec = byName.get(arg);
      if (spec === void 0) {
        if (arg === "--help" || arg === "-h") {
          flags.set("--help", true);
          i += 1;
          continue;
        }
        throw new ArgsError(`unknown flag: ${arg}`);
      }
      if (spec.takesValue) {
        const value = argv[i + 1];
        if (value === void 0 || value.startsWith("-")) {
          throw new ArgsError(`flag ${spec.name} requires a value`);
        }
        flags.set(spec.name, value);
        i += 2;
      } else {
        flags.set(spec.name, true);
        i += 1;
      }
    } else {
      positional.push(arg);
      i += 1;
    }
  }
  if (!flags.has("--help")) {
    for (const s of specs) {
      if (s.required && s.takesValue && !flags.has(s.name)) {
        throw new ArgsError(`required flag missing: ${s.name}`);
      }
    }
  }
  return { positional, flags };
}
function flagValue(args, name) {
  const v = args.flags.get(name);
  if (v === void 0 || v === true) return void 0;
  return v;
}
function hasFlag(args, name) {
  return args.flags.get(name) === true;
}
function formatHelp(usage, specs, description) {
  const lines = [];
  if (description !== void 0) {
    lines.push(description);
    lines.push("");
  }
  lines.push(`Usage: ${usage}`);
  if (specs.length > 0) {
    lines.push("");
    lines.push("Options:");
    const labels = specs.map((s) => s.alias !== void 0 ? `${s.alias}, ${s.name}` : `    ${s.name}`);
    const maxLabel = Math.max(...labels.map((l) => l.length));
    for (let i = 0; i < specs.length; i++) {
      const s = specs[i];
      const label = labels[i];
      const valueHint = s.takesValue ? " <value>" : "";
      const req = s.required ? " (required)" : "";
      lines.push(`  ${label.padEnd(maxLabel)}${valueHint.padEnd(10)}  ${s.description}${req}`);
    }
  }
  return lines.join("\n");
}

// src/util/bounded-read.ts
import { readFileSync, statSync } from "node:fs";
var DEFAULT_MAX_BYTES = 67108864;
function validateMaxBytes(n, label = "--max-bytes") {
  if (typeof n !== "number" || !Number.isFinite(n) || Number.isNaN(n)) {
    throw new Error(`${label} must be a finite number; got ${String(n)}`);
  }
  if (!Number.isInteger(n)) {
    throw new Error(`${label} must be an integer; got ${String(n)}`);
  }
  if (!Number.isSafeInteger(n)) {
    throw new Error(`${label} must be a safe integer; got ${String(n)}`);
  }
  if (n <= 0) {
    throw new Error(`${label} must be a positive integer; got ${String(n)}`);
  }
  return n;
}
function parseMaxBytesFlag(raw) {
  if (raw === void 0) return DEFAULT_MAX_BYTES;
  const n = Number(raw);
  return validateMaxBytes(n);
}
function checkBounded(path, opts) {
  const cap = opts?.maxBytes !== void 0 ? validateMaxBytes(opts.maxBytes) : DEFAULT_MAX_BYTES;
  const label = opts?.label ?? path;
  let stat;
  try {
    stat = statSync(path);
  } catch (err2) {
    const e = err2;
    throw new Error(
      `cannot stat ${label}: ${typeof e.code === "string" ? e.code : e.message ?? String(err2)}`
    );
  }
  if (!stat.isFile()) {
    throw new Error(`${label} is not a regular file`);
  }
  if (stat.size > cap) {
    throw new Error(
      `${label} exceeds maximum size of ${String(cap)} bytes; got ${String(stat.size)} bytes`
    );
  }
  return { cap, label };
}
function readBoundedFile(path, opts) {
  checkBounded(path, opts);
  return readFileSync(path);
}
function readBoundedFileText(path, opts) {
  checkBounded(path, opts);
  return readFileSync(path, "utf8");
}

// src/util/hex.ts
var MAX_HEX_CHARS = 8192;
function hexToBytes(hex) {
  if (typeof hex !== "string") {
    throw new Error("hex input must be a string");
  }
  if (hex.length > MAX_HEX_CHARS) {
    throw new Error(
      `hex string exceeds maximum length of ${String(MAX_HEX_CHARS)} characters; got ${String(hex.length)}`
    );
  }
  const clean = hex.replace(/\s+/g, "").toLowerCase();
  if (clean.length === 0) {
    throw new Error("hex string is empty");
  }
  if (clean.length > MAX_HEX_CHARS) {
    throw new Error(
      `hex string exceeds maximum length of ${String(MAX_HEX_CHARS)} characters; got ${String(clean.length)}`
    );
  }
  if (clean.length % 2 !== 0) {
    throw new Error(`hex string has odd length: ${String(clean.length)}`);
  }
  if (!/^[0-9a-f]+$/.test(clean)) {
    throw new Error("hex string contains non-hex characters");
  }
  const bytes2 = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes2.length; i++) {
    bytes2[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes2;
}
function bytesToHex(bytes2) {
  let hex = "";
  for (const b of bytes2) {
    hex += b.toString(16).padStart(2, "0");
  }
  return hex;
}

// src/util/pem.ts
import { createPrivateKey as createPrivateKey2, createPublicKey } from "node:crypto";
var MAX_PEM_CHARS = 16384;
function looksLikePem(text) {
  return text.trimStart().startsWith("-----BEGIN ");
}
function assertSingleBlock(text, what) {
  if (text.length > MAX_PEM_CHARS) {
    throw new Error(`${what}: PEM text exceeds ${String(MAX_PEM_CHARS)} characters`);
  }
  const begins = text.split("-----BEGIN ").length - 1;
  const ends = text.split("-----END ").length - 1;
  if (begins !== 1 || ends !== 1) {
    throw new Error(`${what}: PEM input must hold exactly one PEM block (found ${String(begins)} BEGIN and ${String(ends)} END lines)`);
  }
}
function b64urlToBytes(v, label, length) {
  if (typeof v !== "string") throw new Error(`${label}: missing from the key export`);
  const b = new Uint8Array(Buffer.from(v, "base64url"));
  if (b.length !== length) throw new Error(`${label}: expected ${String(length)} bytes; got ${String(b.length)}`);
  return b;
}
function parsePrivateKeyPem(text) {
  assertSingleBlock(text, "private key");
  if (/-----BEGIN ENCRYPTED PRIVATE KEY-----/.test(text) || /Proc-Type:\s*4,ENCRYPTED/.test(text)) {
    throw new Error("private key PEM is encrypted; encrypted PEM keys are not supported (decrypt the key first)");
  }
  let jwk;
  try {
    jwk = createPrivateKey2({ key: text, format: "pem" }).export({ format: "jwk" });
  } catch (err2) {
    throw new Error(`private key PEM could not be read: ${err2.message}`);
  }
  if (jwk.kty === "OKP" && jwk.crv === "Ed25519") {
    return { kind: "ed25519", secret: b64urlToBytes(jwk.d, "Ed25519 private key", 32) };
  }
  if (jwk.kty === "EC" && jwk.crv === "P-256") {
    return { kind: "p256", secret: b64urlToBytes(jwk.d, "P-256 private scalar", 32) };
  }
  throw new Error(`private key PEM holds an unsupported key (kty ${String(jwk.kty)}${jwk.crv !== void 0 ? `, curve ${jwk.crv}` : ""}); only Ed25519 and P-256 are supported`);
}
function parsePublicKeyPem(text) {
  assertSingleBlock(text, "public key");
  let jwk;
  try {
    jwk = createPublicKey({ key: text, format: "pem" }).export({ format: "jwk" });
  } catch (err2) {
    throw new Error(`public key PEM could not be read: ${err2.message}`);
  }
  if (jwk.kty === "OKP" && jwk.crv === "Ed25519") {
    return { kind: "ed25519", bytes: b64urlToBytes(jwk.x, "Ed25519 public key", 32) };
  }
  if (jwk.kty === "EC" && jwk.crv === "P-256") {
    const out = new Uint8Array(65);
    out[0] = 4;
    out.set(b64urlToBytes(jwk.x, "P-256 public x", 32), 1);
    out.set(b64urlToBytes(jwk.y, "P-256 public y", 32), 33);
    return { kind: "p256", bytes: out };
  }
  throw new Error(`public key PEM holds an unsupported key (kty ${String(jwk.kty)}${jwk.crv !== void 0 ? `, curve ${jwk.crv}` : ""}); only Ed25519 and P-256 are supported`);
}
function loadSecretKey(text, format, alg, hexDecoder) {
  const usePem = format === "pem" || format === "auto" && looksLikePem(text);
  if (!usePem) return hexDecoder(text.trim());
  if (!looksLikePem(text)) {
    throw new Error("--key-format pem was given but the key file is not PEM (it does not start with a -----BEGIN line)");
  }
  const k = parsePrivateKeyPem(text);
  if (k.kind === "p256" && alg === "EdDSA") {
    throw new Error("the PEM key is a P-256 key; sign it with --alg ES256 or ESP256");
  }
  if (k.kind === "ed25519" && alg !== "EdDSA") {
    throw new Error(`the PEM key is an Ed25519 key; it can only be used with --alg EdDSA, not ${alg}`);
  }
  return k.secret;
}

// src/commands/cosign.ts
function requireInputStreamId(envelopeBytes) {
  const s = parseProtectedHeaders(parseCoseSign(envelopeBytes).bodyProtectedHeaders).streamId;
  if (typeof s !== "string" || s.length === 0) {
    throw new Error("the input envelope carries no stream ID: cosign keeps the input's stream ID and cannot add one; sign it again with --stream-id (nothing was written)");
  }
}
function cosignWithImplOwnedKeyCleanup(secretKey, params) {
  try {
    requireInputStreamId(params.envelopeBytes);
    if (secretKey.length !== 32) {
      throw new Error(
        `cosigner secret key must decode to 32 bytes; got ${String(secretKey.length)}`
      );
    }
    const publicKey = ed25519PublicKey(secretKey);
    const cosigner = {
      issuerId: params.issuerId,
      keyVersion: params.keyVersion,
      secretKey,
      publicKey
    };
    const cosigned = cosignAttestationWithSecretKeyCleanup(
      params.envelopeBytes,
      cosigner
    );
    writeFileSync(params.outputPath, cosigned);
    return cosigned.length;
  } finally {
    zeroizeSecretKey(secretKey);
  }
}
function cosignEs256WithImplOwnedKeyCleanup(secretKey, alg, params) {
  try {
    requireInputStreamId(params.envelopeBytes);
    if (secretKey.length !== 32) {
      throw new Error(`cosigner secret key must decode to 32 bytes; got ${String(secretKey.length)}`);
    }
    const kp = es256KeyPairFromPrivateScalar(secretKey);
    const cosigned = cosignMixedAttestation(params.envelopeBytes, {
      kind: "p256",
      issuerId: params.issuerId,
      keyVersion: params.keyVersion,
      publicKey: kp.publicKey,
      sign: kp.sign,
      alg: alg === "ES256" ? ES256_ALG : ESP256_ALG
    });
    writeFileSync(params.outputPath, cosigned);
    return cosigned.length;
  } finally {
    zeroizeSecretKey(secretKey);
  }
}
var SPECS = [
  { name: "--input", required: true, takesValue: true, description: "path to an existing COSE_Sign envelope file" },
  { name: "--key", required: true, takesValue: true, description: "path to the cosigner's secret-key file (32 bytes as hex: an Ed25519 seed, or a P-256 private scalar with --alg ES256|ESP256; or one unencrypted PEM block)" },
  { name: "--alg", required: false, takesValue: true, description: "cosigner signature algorithm: EdDSA (default), ES256 (COSE -7) or ESP256 (COSE -9); the verifier bundle must hold a 32-byte Ed25519 key or a 65-byte P-256 point to match" },
  { name: "--key-format", required: false, takesValue: true, description: "key file format: auto (default; PEM when the file starts with -----BEGIN), hex or pem" },
  { name: "--issuer", required: true, takesValue: true, description: "cosigner issuer identifier string" },
  { name: "--key-version", required: false, takesValue: true, description: "cosigner key version (default: 0)" },
  { name: "--output", required: true, takesValue: true, description: "path to write the cosigned envelope to" },
  { name: "--max-bytes", required: false, takesValue: true, description: `max bytes per file read (default: ${String(DEFAULT_MAX_BYTES)})` }
];
function showHelp() {
  console.log(
    formatHelp(
      "blackbox cosign [options]",
      SPECS,
      "Append a cosigner signature to an existing COSE_Sign multi-signer attestation envelope."
    )
  );
}
function parseNonNegativeInt(s, label) {
  const n = Number(s);
  if (!Number.isInteger(n) || n < 0 || !Number.isSafeInteger(n)) {
    throw new Error(`${label} must be a non-negative safe integer; got "${s}"`);
  }
  return n;
}
function runCosign(argv) {
  let args;
  try {
    args = parseArgs(argv, SPECS);
  } catch (err2) {
    if (err2 instanceof ArgsError) {
      console.error(`error: ${err2.message}`);
      console.error("");
      showHelp();
      return 2;
    }
    throw err2;
  }
  if (args.flags.has("--help")) {
    showHelp();
    return 0;
  }
  try {
    const inputPath = flagValue(args, "--input");
    const keyPath = flagValue(args, "--key");
    const issuerId = flagValue(args, "--issuer");
    const keyVersion = parseNonNegativeInt(flagValue(args, "--key-version") ?? "0", "--key-version");
    const outputPath = flagValue(args, "--output");
    const maxBytes = parseMaxBytesFlag(flagValue(args, "--max-bytes"));
    const envelopeBytes = new Uint8Array(
      readBoundedFile(inputPath, { maxBytes, label: "input envelope file" })
    );
    const algRaw = flagValue(args, "--alg") ?? "EdDSA";
    if (algRaw !== "EdDSA" && algRaw !== "ES256" && algRaw !== "ESP256") {
      throw new Error(`--alg must be EdDSA, ES256 or ESP256; got "${algRaw}"`);
    }
    const keyFormatRaw = flagValue(args, "--key-format") ?? "auto";
    if (keyFormatRaw !== "auto" && keyFormatRaw !== "hex" && keyFormatRaw !== "pem") {
      throw new Error(`--key-format must be auto, hex or pem; got "${keyFormatRaw}"`);
    }
    const secretKey = loadSecretKey(
      readBoundedFileText(keyPath, { maxBytes, label: "cosigner secret-key file" }),
      keyFormatRaw,
      algRaw,
      hexToBytes
    );
    const params = { issuerId, keyVersion, envelopeBytes, outputPath };
    const cosignedLength = algRaw === "EdDSA" ? cosignWithImplOwnedKeyCleanup(secretKey, params) : cosignEs256WithImplOwnedKeyCleanup(secretKey, algRaw, params);
    console.log(`cosigned: wrote ${String(cosignedLength)} bytes to ${outputPath}`);
    return 0;
  } catch (err2) {
    console.error(`error: ${err2.message}`);
    return 1;
  }
}

// src/commands/inspect.ts
var SPECS2 = [
  { name: "--max-bytes", required: false, takesValue: true, description: `max bytes per file read (default: ${String(DEFAULT_MAX_BYTES)})` }
];
function showHelp2() {
  console.log(
    formatHelp(
      "blackbox inspect <envelope-file>",
      SPECS2,
      "Inspect a COSE_Sign1 envelope's protected headers and structural sizes. Performs NO cryptographic verification."
    )
  );
}
function runInspect(argv) {
  let args;
  try {
    args = parseArgs(argv, SPECS2);
  } catch (err2) {
    if (err2 instanceof ArgsError) {
      console.error(`error: ${err2.message}`);
      console.error("");
      showHelp2();
      return 2;
    }
    throw err2;
  }
  if (args.flags.has("--help")) {
    showHelp2();
    return 0;
  }
  try {
    if (args.positional.length !== 1) {
      throw new ArgsError("inspect requires exactly one positional argument: <envelope-file>");
    }
    const envelopePath = args.positional[0];
    const maxBytes = parseMaxBytesFlag(flagValue(args, "--max-bytes"));
    const envelopeBytes = new Uint8Array(
      readBoundedFile(envelopePath, { maxBytes, label: "envelope file" })
    );
    const envelope = parseEnvelope(envelopeBytes);
    const headers = parseProtectedHeaders(envelope.protectedHeaders);
    console.log(`envelope: ${envelopePath}`);
    console.log(`  total bytes:             ${String(envelopeBytes.length)}`);
    console.log(`  protected headers bytes: ${String(envelope.protectedHeaders.length)}`);
    console.log(`  payload bytes:           ${String(envelope.payload.length)}`);
    console.log(`  signature bytes:         ${String(envelope.signature.length)}`);
    console.log("");
    console.log("protected headers:");
    const algName2 = headers.alg === -8 ? "EdDSA" : headers.alg === -7 ? "ES256" : headers.alg === -9 ? "ESP256" : "unknown";
    console.log(`  alg:            ${String(headers.alg)} (${algName2}; EdDSA = -8, ES256 = -7, ESP256 = -9)`);
    console.log(`  issuer_id:      ${headers.issuerId}`);
    console.log(`  key_version:    ${String(headers.keyVersion)}`);
    console.log(`  nonce (hex):    ${bytesToHex(headers.nonce)}`);
    console.log(`  counter:        ${String(headers.counter)}`);
    console.log(`  timestamp:      ${headers.timestamp}`);
    console.log(`  bundle_version: ${String(headers.bundleVersion)}`);
    return 0;
  } catch (err2) {
    if (err2 instanceof ArgsError) {
      console.error(`error: ${err2.message}`);
      console.error("");
      showHelp2();
      return 2;
    }
    console.error(`error: ${err2.message}`);
    return 1;
  }
}

// src/commands/sign.ts
import { randomBytes } from "node:crypto";
import { writeFileSync as writeFileSync2 } from "node:fs";
function requireStreamId2(streamId) {
  if (typeof streamId !== "string" || streamId.length === 0) {
    throw new Error("--stream-id is required: it names the sequence this receipt belongs to (no default; nothing was written)");
  }
  return streamId;
}
function signEs256WithImplOwnedKeyCleanup(secretKey, alg, params) {
  try {
    if (secretKey.length !== 32) {
      throw new Error(`secret key must decode to 32 bytes; got ${String(secretKey.length)}`);
    }
    if (params.nonce.length !== 16) {
      throw new Error(`nonce must be 16 bytes (32 hex chars); got ${String(params.nonce.length)}`);
    }
    const kp = es256KeyPairFromPrivateScalar(secretKey);
    const envelope = issueEs256Attestation({
      issuerId: params.issuerId,
      keyVersion: params.keyVersion,
      publicKey: kp.publicKey,
      sign: kp.sign,
      alg: alg === "ES256" ? ES256_ALG : ESP256_ALG,
      nonce: params.nonce,
      counter: params.counter,
      timestamp: params.timestamp,
      bundleVersion: params.bundleVersion,
      payload: params.payload,
      streamId: requireStreamId2(params.streamId),
      ...params.receiptKind !== void 0 ? { receiptKind: params.receiptKind } : {},
      ...params.prevHash !== void 0 ? { prevHash: params.prevHash } : {},
      ...params.tagged === true ? { emitTag18: true } : {}
    });
    writeFileSync2(params.outputPath, envelope);
    return envelope.length;
  } finally {
    zeroizeSecretKey(secretKey);
  }
}
function signWithImplOwnedKeyCleanup(secretKey, params) {
  try {
    if (secretKey.length !== 32) {
      throw new Error(
        `secret key must decode to 32 bytes; got ${String(secretKey.length)}`
      );
    }
    if (params.nonce.length !== 16) {
      throw new Error(
        `nonce must be 16 bytes (32 hex chars); got ${String(params.nonce.length)}`
      );
    }
    const publicKey = ed25519PublicKey(secretKey);
    const input = {
      issuerId: params.issuerId,
      keyVersion: params.keyVersion,
      secretKey,
      publicKey,
      nonce: params.nonce,
      counter: params.counter,
      timestamp: params.timestamp,
      bundleVersion: params.bundleVersion,
      payload: params.payload,
      streamId: requireStreamId2(params.streamId),
      ...params.receiptKind !== void 0 ? { receiptKind: params.receiptKind } : {},
      ...params.prevHash !== void 0 ? { prevHash: params.prevHash } : {},
      ...params.tagged === true ? { emitTag18: true } : {}
    };
    const envelope = issueAttestationWithSecretKeyCleanup(input);
    writeFileSync2(params.outputPath, envelope);
    return envelope.length;
  } finally {
    zeroizeSecretKey(secretKey);
  }
}
var SPECS3 = [
  { name: "--payload", required: true, takesValue: true, description: "path to the payload file to sign" },
  { name: "--key", required: true, takesValue: true, description: "path to the secret-key file (32 bytes as hex: an Ed25519 seed, or a P-256 private scalar with --alg ES256|ESP256; or one unencrypted PEM block, PKCS#8 for Ed25519 or P-256, SEC1 for P-256)" },
  { name: "--key-format", required: false, takesValue: true, description: "key file format: auto (default; PEM when the file starts with -----BEGIN), hex or pem" },
  { name: "--alg", required: false, takesValue: true, description: "signature algorithm: EdDSA (default), ES256 (COSE -7) or ESP256 (COSE -9); the verifier bundle must hold a 32-byte Ed25519 key or a 65-byte P-256 point to match" },
  { name: "--issuer", required: true, takesValue: true, description: "issuer identifier string" },
  { name: "--counter", required: true, takesValue: true, description: "monotonic counter (non-negative integer)" },
  { name: "--bundle-version", required: true, takesValue: true, description: "trust-anchor bundle version" },
  { name: "--key-version", required: false, takesValue: true, description: "issuer key version (default: 0)" },
  { name: "--nonce", required: false, takesValue: true, description: "16-byte nonce as hex (default: cryptographically random)" },
  { name: "--timestamp", required: false, takesValue: true, description: "RFC3339-UTC timestamp (default: current UTC)" },
  { name: "--stream-id", required: true, takesValue: true, description: "stream id: names the SEQUENCE this receipt belongs to (one id for the whole sequence, not a new one per request); required, there is no default" },
  { name: "--receipt-kind", required: false, takesValue: true, description: "receipt kind string" },
  { name: "--prev-hash", required: false, takesValue: true, description: 'previous receipt content hash (64 hex chars) or "none" for an explicit genesis marker' },
  { name: "--tagged", required: false, takesValue: false, description: "write the CBOR tag 18 (COSE_Sign1) form for outside COSE libraries; Blackbox verify reads the untagged form only" },
  { name: "--output", required: true, takesValue: true, description: "path to write the signed envelope to" },
  { name: "--max-bytes", required: false, takesValue: true, description: `max bytes per file read (default: ${String(DEFAULT_MAX_BYTES)})` }
];
function showHelp3() {
  console.log(
    formatHelp(
      "blackbox sign [options]",
      SPECS3,
      "Issue a signed COSE_Sign1 attestation over a payload file."
    )
  );
}
function toRfc3339Utc(d) {
  return d.toISOString().replace(/\.\d+Z$/, "Z");
}
function parseNonNegativeInt2(s, label) {
  const n = Number(s);
  if (!Number.isInteger(n) || n < 0 || !Number.isSafeInteger(n)) {
    throw new Error(`${label} must be a non-negative safe integer; got "${s}"`);
  }
  return n;
}
function runSign(argv) {
  let args;
  try {
    args = parseArgs(argv, SPECS3);
  } catch (err2) {
    if (err2 instanceof ArgsError) {
      console.error(`error: ${err2.message}`);
      console.error("");
      showHelp3();
      return 2;
    }
    throw err2;
  }
  if (args.flags.has("--help")) {
    showHelp3();
    return 0;
  }
  try {
    const payloadPath = flagValue(args, "--payload");
    const keyPath = flagValue(args, "--key");
    const issuerId = flagValue(args, "--issuer");
    const counter = BigInt(flagValue(args, "--counter"));
    if (counter < 0n) {
      throw new Error("--counter must be non-negative");
    }
    const bundleVersion = parseNonNegativeInt2(flagValue(args, "--bundle-version"), "--bundle-version");
    const keyVersion = parseNonNegativeInt2(flagValue(args, "--key-version") ?? "0", "--key-version");
    const nonceArg = flagValue(args, "--nonce");
    const timestamp = flagValue(args, "--timestamp") ?? toRfc3339Utc(/* @__PURE__ */ new Date());
    const outputPath = flagValue(args, "--output");
    const maxBytes = parseMaxBytesFlag(flagValue(args, "--max-bytes"));
    const algRaw = flagValue(args, "--alg") ?? "EdDSA";
    if (algRaw !== "EdDSA" && algRaw !== "ES256" && algRaw !== "ESP256") {
      throw new Error(`--alg must be EdDSA, ES256 or ESP256; got "${algRaw}"`);
    }
    const algFlag = algRaw;
    const payloadBuf = readBoundedFile(payloadPath, { maxBytes, label: "payload file" });
    const nonce = nonceArg !== void 0 ? hexToBytes(nonceArg) : new Uint8Array(randomBytes(16));
    const keyFormatRaw = flagValue(args, "--key-format") ?? "auto";
    if (keyFormatRaw !== "auto" && keyFormatRaw !== "hex" && keyFormatRaw !== "pem") {
      throw new Error(`--key-format must be auto, hex or pem; got "${keyFormatRaw}"`);
    }
    const secretKey = loadSecretKey(
      readBoundedFileText(keyPath, { maxBytes, label: "secret-key file" }),
      keyFormatRaw,
      algFlag,
      hexToBytes
    );
    const streamId = flagValue(args, "--stream-id");
    const receiptKind = flagValue(args, "--receipt-kind");
    const prevHashFlag = flagValue(args, "--prev-hash");
    let prevHash;
    if (prevHashFlag !== void 0) {
      if (prevHashFlag === "none") prevHash = null;
      else {
        prevHash = hexToBytes(prevHashFlag);
        if (prevHash.length !== 32) throw new Error(`--prev-hash must be 64 hex characters (32 bytes); got ${String(prevHash.length)} bytes`);
      }
    }
    const params = {
      issuerId,
      keyVersion,
      nonce,
      counter,
      timestamp,
      bundleVersion,
      payload: new Uint8Array(payloadBuf),
      outputPath,
      ...streamId !== void 0 ? { streamId } : {},
      ...receiptKind !== void 0 ? { receiptKind } : {},
      ...prevHash !== void 0 ? { prevHash } : {},
      ...args.flags.get("--tagged") === true ? { tagged: true } : {}
    };
    const envelopeLength = algFlag === "EdDSA" ? signWithImplOwnedKeyCleanup(secretKey, params) : signEs256WithImplOwnedKeyCleanup(secretKey, algFlag, params);
    console.log(`signed: wrote ${String(envelopeLength)} bytes to ${outputPath}`);
    return 0;
  } catch (err2) {
    console.error(`error: ${err2.message}`);
    return 1;
  }
}

// ../core/src/replay-tracker-file.ts
import { randomBytes as randomBytes2 } from "node:crypto";
import {
  closeSync,
  existsSync,
  fsyncSync,
  linkSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync as readFileSync2,
  renameSync,
  unlinkSync,
  writeFileSync as writeFileSync3,
  writeSync
} from "node:fs";
import { basename as pathBasename, dirname as pathDirname } from "node:path";

// ../core/src/replay-tracker-file-internals.ts
var STATE_FILE_VERSION = 2;
var LEGACY_STATE_FILE_VERSION = 1;
var DEFAULT_LOCK_RETRY_DELAY_MS = 10;
var DEFAULT_LOCK_DEADLINE_MS = 6e4;
function tmpPath(p) {
  return `${p}.tmp`;
}
function lockPath(p) {
  return `${p}.lock`;
}

// ../core/src/replay-tracker-file.ts
var FileBackedReplayTrackerError = class extends Error {
  constructor(message) {
    super(message);
    this.name = "FileBackedReplayTrackerError";
  }
};
var FS_EXISTS = existsSync;
var FS_READ = readFileSync2;
var FS_WRITE = writeFileSync3;
var FS_OPEN = openSync;
var FS_WRITE_FD = writeSync;
var FS_FSYNC = fsyncSync;
var FS_CLOSE = closeSync;
var FS_UNLINK = unlinkSync;
var FS_RENAME = renameSync;
var FS_MKDIR = mkdirSync;
var FS_LINK = linkSync;
var FS_READDIR = readdirSync;
var RANDOM_BYTES = randomBytes2;
var basename = pathBasename;
var dirname = pathDirname;
var DATE_NOW = Date.now;
var PROCESS_PID = process.pid;
var PROCESS_KILL = process.kill.bind(process);
var JSON_PARSE = JSON.parse;
var JSON_STRINGIFY = JSON.stringify;
var BIGINT = BigInt;
var MAP_CTOR = Map;
var SET_CTOR = Set;
var MATH_MIN = Math.min;
var MATH_RANDOM = Math.random;
var ATOMICS_WAIT = Atomics.wait;
var ARRAY_IS_ARRAY = Array.isArray;
var INT32_ARRAY = Int32Array;
var SHARED_ARRAY_BUFFER = SharedArrayBuffer;
var DEFAULT_FS = Object.freeze({
  existsSync: (p) => FS_EXISTS(p),
  readFileSync: (p, encoding) => FS_READ(p, encoding),
  writeFileSync: (p, data) => FS_WRITE(p, data),
  openSync: (p, flags) => FS_OPEN(p, flags),
  writeSync: (fd, data) => FS_WRITE_FD(fd, data),
  fsyncSync: (fd) => FS_FSYNC(fd),
  closeSync: (fd) => FS_CLOSE(fd),
  unlinkSync: (p) => FS_UNLINK(p),
  renameSync: (from, to) => FS_RENAME(from, to),
  mkdirSync: (p, opts) => {
    FS_MKDIR(p, opts);
  },
  linkSync: (existing, newPath) => FS_LINK(existing, newPath),
  readdirSync: (p) => FS_READDIR(p)
});
var APPROVED_FILE_BACKED = /* @__PURE__ */ new WeakMap();
var FILE_BACKED_PROTO = /* @__PURE__ */ trackerPrototype("BlackBoxFileBackedReplayTracker");
function bytesToHex2(bytes2) {
  const out = [];
  for (let i = 0; i < bytes2.length; i++) {
    const b = bytes2[i];
    if (b === void 0) throw new Error("undefined byte in nonce");
    out.push(b.toString(16).padStart(2, "0"));
  }
  return out.join("");
}
function defaultIsAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    PROCESS_KILL(pid, 0);
    return true;
  } catch (err2) {
    return errCode(err2) !== "ESRCH";
  }
}
var sleepCell = null;
function sleepSync(ms) {
  if (ms <= 0) return;
  try {
    sleepCell ??= new INT32_ARRAY(new SHARED_ARRAY_BUFFER(4));
    ATOMICS_WAIT(sleepCell, 0, 0, ms);
  } catch {
    const start = DATE_NOW();
    while (DATE_NOW() - start < ms) {
    }
  }
}
function fsyncDirIfPossible(fs, dir) {
  try {
    const fd = fs.openSync(dir, "r");
    try {
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
  } catch {
  }
}
function isScopeList(v) {
  if (!ARRAY_IS_ARRAY(v)) return false;
  for (const s of v) {
    if (typeof s !== "object" || s === null) return false;
    const sv = s;
    if (typeof sv["key"] !== "string") return false;
    if (!ARRAY_IS_ARRAY(sv["nonces"])) return false;
    for (const n of sv["nonces"]) {
      if (typeof n !== "string") return false;
    }
    if (sv["maxCounter"] !== null && typeof sv["maxCounter"] !== "string") return false;
  }
  return true;
}
function isPersistentState(x) {
  if (typeof x !== "object" || x === null) return false;
  const o = x;
  if (typeof o["version"] !== "number") return false;
  if (!isScopeList(o["scopes"])) return false;
  if (o["unmigratable"] !== void 0 && !isScopeList(o["unmigratable"])) return false;
  return true;
}
var isDecimal = (s) => {
  if (s.length === 0 || s.length > 1 && s[0] === "0") return false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 48 || c > 57) return false;
  }
  return true;
};
function legacyDecompositions(key) {
  const out = [];
  for (let i = 1; i < key.length; i++) {
    if (key[i] !== ":") continue;
    for (let j = i + 1; j < key.length; j++) {
      if (key[j] !== "|") continue;
      const kv = key.slice(i + 1, j);
      if (!isDecimal(kv) || !isVersionInRange(Number(kv))) continue;
      out.push({ issuerKeyId: { issuerId: key.slice(0, i), keyVersion: Number(kv) }, streamId: key.slice(j + 1) });
    }
  }
  return out;
}
function migrateV1(state) {
  const scopes = [];
  const unmigratable = [];
  const seen = new SET_CTOR();
  for (const s of state.scopes) {
    const d = legacyDecompositions(s.key);
    const newKey = d.length === 1 ? encodeReplayScope(d[0]) : null;
    if (newKey === null || seen.has(newKey)) {
      unmigratable.push(s);
      continue;
    }
    seen.add(newKey);
    scopes.push({ key: newKey, nonces: s.nonces, maxCounter: s.maxCounter });
  }
  return { version: STATE_FILE_VERSION, scopes, unmigratable };
}
function loadState(fs, p) {
  const raw = loadRawState(fs, p);
  if (raw.version === LEGACY_STATE_FILE_VERSION) return { state: migrateV1(raw), migrated: true };
  return { state: { version: raw.version, scopes: raw.scopes, unmigratable: raw.unmigratable ?? [] }, migrated: false };
}
function loadRawState(fs, p) {
  if (!fs.existsSync(p)) {
    return { version: STATE_FILE_VERSION, scopes: [], unmigratable: [] };
  }
  let text;
  try {
    text = fs.readFileSync(p, "utf8");
  } catch (err2) {
    throw new FileBackedReplayTrackerError(
      `failed to read tracker state at ${p}: ${err2.message}`
    );
  }
  if (text.length === 0) {
    throw new FileBackedReplayTrackerError(
      `tracker state at ${p} is empty (possible truncation)`
    );
  }
  let parsed;
  try {
    parsed = JSON_PARSE(text);
  } catch {
    throw new FileBackedReplayTrackerError(
      `tracker state at ${p} is not valid JSON`
    );
  }
  if (!isPersistentState(parsed)) {
    throw new FileBackedReplayTrackerError(`tracker state at ${p} is malformed`);
  }
  if (parsed.version !== STATE_FILE_VERSION && parsed.version !== LEGACY_STATE_FILE_VERSION) {
    throw new FileBackedReplayTrackerError(
      `tracker state at ${p} has unsupported version ${String(parsed.version)}; expected ${String(STATE_FILE_VERSION)}`
    );
  }
  return parsed;
}
function stateToMap(state) {
  const m = new MAP_CTOR();
  for (const s of state.scopes) {
    m.set(s.key, {
      seenNonces: new SET_CTOR(s.nonces),
      maxCounter: s.maxCounter === null ? null : BIGINT(s.maxCounter)
    });
  }
  return m;
}
function mapToState(m, unmigratable) {
  const keys = [...m.keys()].sort();
  const scopes = [];
  for (const key of keys) {
    const v = m.get(key);
    scopes.push({
      key,
      nonces: [...v.seenNonces].sort(),
      maxCounter: v.maxCounter === null ? null : v.maxCounter.toString()
    });
  }
  return { version: STATE_FILE_VERSION, scopes, unmigratable };
}
function saveState(fs, p, state, beforePublish) {
  const dir = dirname(p);
  try {
    fs.mkdirSync(dir, { recursive: true });
  } catch {
  }
  if (fs.existsSync(tmpPath(p))) {
    try {
      fs.unlinkSync(tmpPath(p));
    } catch {
    }
  }
  const text = JSON_STRINGIFY(state);
  const fd = fs.openSync(tmpPath(p), "wx");
  try {
    fs.writeSync(fd, text);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  if (beforePublish !== void 0) {
    try {
      beforePublish();
    } catch (err2) {
      try {
        fs.unlinkSync(tmpPath(p));
      } catch {
      }
      throw err2;
    }
  }
  renameWithRetry(fs, tmpPath(p), p);
  fsyncDirIfPossible(fs, dir);
}
var RENAME_RETRIES = 50;
var RENAME_RETRY_DELAY_MS = 10;
function renameWithRetry(fs, from, to) {
  for (let attempt = 0; ; attempt++) {
    try {
      fs.renameSync(from, to);
      return;
    } catch (err2) {
      const code = err2.code;
      const busy = code === "EPERM" || code === "EBUSY" || code === "EACCES";
      if (!busy || attempt >= RENAME_RETRIES) throw err2;
      sleepSync(RENAME_RETRY_DELAY_MS);
    }
  }
}
function randomToken() {
  return RANDOM_BYTES(8).toString("hex");
}
function parseLock(contents) {
  if (contents.length === 0) return null;
  const parts = contents.split("\n");
  if (parts.length < 3) return null;
  const a = (parts[0] ?? "").trim();
  const b = (parts[1] ?? "").trim();
  if (a === "" || b === "") return null;
  const pid = Number(a);
  const ts = Number(b);
  if (!Number.isFinite(pid) || !Number.isFinite(ts)) return null;
  const tok = parts[2] ?? "";
  return { pid, token: tok === "" ? null : tok };
}
function holderIsDead(info, isAlive) {
  if (!Number.isInteger(info.pid) || info.pid <= 0) return true;
  return !isAlive(info.pid);
}
function errCode(err2) {
  return err2?.code;
}
function isContention(code) {
  return code === "EEXIST" || code === "EPERM" || code === "EACCES" || code === "EBUSY";
}
function lockContent(now, token) {
  return `${String(PROCESS_PID)}
${String(now())}
${token}
`;
}
function createLock(fs, p, content, linkUsable) {
  const lp = lockPath(p);
  if (fs.linkSync !== void 0 && linkUsable.ok) {
    const tmp = `${lp}.new.${String(PROCESS_PID)}.${randomToken()}`;
    const fd2 = fs.openSync(tmp, "wx");
    try {
      fs.writeSync(fd2, content);
      fs.fsyncSync(fd2);
    } finally {
      fs.closeSync(fd2);
    }
    try {
      fs.linkSync(tmp, lp);
    } catch (err2) {
      const c = errCode(err2);
      if (c === "ENOSYS" || c === "ENOTSUP" || c === "EOPNOTSUPP" || c === "EXDEV" || c === "EMLINK") {
        linkUsable.ok = false;
      }
      throw err2;
    } finally {
      try {
        fs.unlinkSync(tmp);
      } catch {
      }
    }
    return;
  }
  const fd = fs.openSync(lp, "wx");
  try {
    fs.writeSync(fd, content);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}
function reclaimDeadLock(fs, p, seen) {
  const stale = `${lockPath(p)}.stale.${String(PROCESS_PID)}.${randomToken()}`;
  try {
    fs.renameSync(lockPath(p), stale);
  } catch {
    return;
  }
  let moved = "";
  try {
    moved = fs.readFileSync(stale, "utf8");
  } catch {
  }
  if (moved !== seen && fs.linkSync !== void 0) {
    try {
      fs.linkSync(stale, lockPath(p));
    } catch {
    }
  }
  try {
    fs.unlinkSync(stale);
  } catch {
  }
}
function ticketPrefix(p) {
  return `${basename(p)}.q.`;
}
function ticketPid(name, prefix) {
  const rest = name.slice(prefix.length).split(".");
  return Number(rest[1]);
}
function listTickets(fs, p) {
  try {
    const prefix = ticketPrefix(p);
    return fs.readdirSync(dirname(p)).filter((n) => n.startsWith(prefix)).sort();
  } catch {
    return [];
  }
}
function takeTicket(fs, p) {
  const prefix = ticketPrefix(p);
  let maxSeq = 0;
  for (const t of listTickets(fs, p)) {
    const seq = Number(t.slice(prefix.length).split(".")[0]);
    if (Number.isFinite(seq) && seq > maxSeq) maxSeq = seq;
  }
  const name = `${prefix}${String(maxSeq + 1).padStart(12, "0")}.${String(PROCESS_PID)}.${randomToken()}`;
  try {
    const fd = fs.openSync(`${dirname(p)}/${name}`, "wx");
    fs.closeSync(fd);
    return name;
  } catch {
    return null;
  }
}
function removeTicket(fs, p, name) {
  try {
    fs.unlinkSync(`${dirname(p)}/${name}`);
  } catch {
  }
}
function isMyTurn(fs, p, mine, isAlive) {
  const prefix = ticketPrefix(p);
  const tickets = listTickets(fs, p);
  if (!tickets.includes(mine)) return "lost";
  for (const t of tickets) {
    if (t === mine) return "turn";
    const pid = ticketPid(t, prefix);
    if (Number.isInteger(pid) && pid > 0 && (pid === PROCESS_PID || isAlive(pid))) return "wait";
    removeTicket(fs, p, t);
  }
  return "lost";
}
function sweepDeadTemps(fs, p, isAlive) {
  try {
    const base = basename(lockPath(p));
    const prefixes = [`${base}.new.`, `${base}.stale.`];
    for (const n of fs.readdirSync(dirname(p))) {
      const pre = prefixes.find((x) => n.startsWith(x));
      if (pre === void 0) continue;
      const pid = Number(n.slice(pre.length).split(".")[0]);
      if (Number.isInteger(pid) && pid > 0 && pid !== PROCESS_PID && !isAlive(pid)) {
        try {
          fs.unlinkSync(`${dirname(p)}/${n}`);
        } catch {
        }
      }
    }
  } catch {
  }
}
function pollDelay(baseMs) {
  if (baseMs <= 0) return 0;
  const hi = MATH_MIN(baseMs, 5);
  return 1 + MATH_RANDOM() * (hi - 1 > 0 ? hi - 1 : 0);
}
function acquireLock(a) {
  const { fs, p } = a;
  try {
    fs.mkdirSync(dirname(p), { recursive: true });
  } catch {
  }
  const token = randomToken();
  const deadline = DATE_NOW() + a.deadlineMs;
  const useQueue = fs.readdirSync !== void 0;
  if (useQueue) sweepDeadTemps(fs, p, a.isAlive);
  const linkUsable = { ok: true };
  let ticket = null;
  let attempts = 0;
  let linkEperm = 0;
  try {
    for (; ; ) {
      if (useQueue) {
        if (ticket === null) ticket = takeTicket(fs, p);
        if (ticket !== null) {
          const st = isMyTurn(fs, p, ticket, a.isAlive);
          if (st === "lost") {
            ticket = null;
            if (DATE_NOW() >= deadline) return null;
            continue;
          }
          if (st === "wait") {
            if (DATE_NOW() >= deadline) return null;
            sleepSync(pollDelay(a.retryDelayMs));
            continue;
          }
        }
      }
      try {
        createLock(fs, p, lockContent(a.now, token), linkUsable);
        return { token };
      } catch (err2) {
        const code = errCode(err2);
        if (!isContention(code)) {
          throw new FileBackedReplayTrackerError(
            `failed to acquire lock at ${lockPath(p)}: ${err2.message}`
          );
        }
        attempts++;
        if (a.maxRetries !== void 0 && attempts >= a.maxRetries) {
          throw new FileBackedReplayTrackerError(
            `unable to acquire lock at ${lockPath(p)} after ${String(a.maxRetries)} attempts (last code ${code ?? "none"})`
          );
        }
        let seen = null;
        try {
          seen = fs.readFileSync(lockPath(p), "utf8");
        } catch {
          seen = null;
        }
        if (seen === null && code === "EPERM" && fs.linkSync !== void 0 && !fs.existsSync(lockPath(p))) {
          linkEperm++;
          if (linkEperm >= 20) linkUsable.ok = false;
        }
        if (seen !== null) {
          linkEperm = 0;
          const info = parseLock(seen);
          if (info !== null && holderIsDead(info, a.isAlive)) {
            reclaimDeadLock(fs, p, seen);
            continue;
          }
        }
        if (DATE_NOW() >= deadline) return null;
        sleepSync(pollDelay(a.retryDelayMs));
      }
    }
  } finally {
    if (ticket !== null) removeTicket(fs, p, ticket);
  }
}
function releaseLock(fs, p, token) {
  let owned = true;
  try {
    const info = parseLock(fs.readFileSync(lockPath(p), "utf8"));
    owned = info !== null && info.token === token;
  } catch {
    owned = true;
  }
  if (!owned) return;
  try {
    fs.unlinkSync(lockPath(p));
  } catch {
  }
}
function assertLockHeld(fs, p, token) {
  let contents;
  try {
    contents = fs.readFileSync(lockPath(p), "utf8");
  } catch {
    throw new FileBackedReplayTrackerError(
      `lock at ${lockPath(p)} lost before publish (missing); not accepting`
    );
  }
  const info = parseLock(contents);
  if (info === null || info.token !== token) {
    throw new FileBackedReplayTrackerError(
      `lock at ${lockPath(p)} lost before publish (owned by another holder); not accepting`
    );
  }
}
function createFileBackedReplayTracker(path, options) {
  const fsOpt = options?._fs;
  const nowOpt = options?._now;
  const aliveOpt = options?._isAlive;
  const fs = fsOpt ?? DEFAULT_FS;
  const now = nowOpt ?? DATE_NOW;
  const isAlive = aliveOpt ?? defaultIsAlive;
  const maxLockRetries = options?.maxLockRetries;
  const lockRetryDelayMs = options?.lockRetryDelayMs ?? DEFAULT_LOCK_RETRY_DELAY_MS;
  const lockDeadlineMs = options?.lockDeadlineMs ?? DEFAULT_LOCK_DEADLINE_MS;
  const injected = fsOpt !== void 0 || nowOpt !== void 0 || aliveOpt !== void 0;
  const recordReplayAttempt = (scope, nonce, counter) => {
    const handle = acquireLock({
      fs,
      p: path,
      isAlive,
      now,
      maxRetries: maxLockRetries,
      retryDelayMs: lockRetryDelayMs,
      deadlineMs: lockDeadlineMs
    });
    if (handle === null) {
      return { accepted: false, reason: "REPLAY_TRACKER_UNAVAILABLE" };
    }
    try {
      const { state, migrated } = loadState(fs, path);
      if (migrated) {
        saveState(fs, path, state, () => {
          assertLockHeld(fs, path, handle.token);
        });
      }
      const unmigratable = state.unmigratable ?? [];
      const legacyKey = serializeReplayScope(scope);
      for (const u of unmigratable) {
        if (u.key === legacyKey) return { accepted: false, reason: "REPLAY_TRACKER_UNAVAILABLE" };
      }
      const scopes = stateToMap(state);
      const key = encodeReplayScope(scope);
      let scopeState = scopes.get(key);
      if (scopeState === void 0) {
        scopeState = { seenNonces: new SET_CTOR(), maxCounter: null };
        scopes.set(key, scopeState);
      }
      const nonceHex = bytesToHex2(nonce);
      if (scopeState.seenNonces.has(nonceHex)) {
        return { accepted: false, reason: "NONCE_REPLAYED" };
      }
      if (scopeState.maxCounter !== null && counter <= scopeState.maxCounter) {
        return {
          accepted: false,
          reason: "COUNTER_ROLLBACK"
        };
      }
      scopeState.seenNonces.add(nonceHex);
      if (scopeState.maxCounter === null || counter > scopeState.maxCounter) {
        scopeState.maxCounter = counter;
      }
      saveState(fs, path, mapToState(scopes, unmigratable), () => {
        assertLockHeld(fs, path, handle.token);
      });
      return { accepted: true };
    } finally {
      releaseLock(fs, path, handle.token);
    }
  };
  if (injected) return { recordReplayAttempt };
  const tracker = sealReplayTracker(FILE_BACKED_PROTO, recordReplayAttempt);
  weakMapSet(APPROVED_FILE_BACKED, tracker, recordReplayAttempt);
  return tracker;
}

// src/util/bundle.ts
function validateKeyIdName(name, label) {
  if (typeof name !== "string") {
    throw new Error(`bundle: ${label} must be a string; got ${typeof name}`);
  }
  if (name.length === 0) {
    throw new Error(`bundle: ${label} is empty`);
  }
  const lastColon = name.lastIndexOf(":");
  if (lastColon === -1) {
    throw new Error(
      `bundle: ${label} must be "<issuerId>:<keyVersion>"; got "${name}"`
    );
  }
  const issuerId = name.slice(0, lastColon);
  if (issuerId.length === 0) {
    throw new Error(`bundle: ${label} issuerId is empty in "${name}"`);
  }
  const keyVersionStr = name.slice(lastColon + 1);
  if (keyVersionStr.length === 0) {
    throw new Error(`bundle: ${label} keyVersion is empty in "${name}"`);
  }
  if (!/^[0-9]+$/.test(keyVersionStr)) {
    throw new Error(
      `bundle: ${label} keyVersion must be a base-10 non-negative integer; got "${keyVersionStr}"`
    );
  }
  const keyVersion = Number(keyVersionStr);
  if (!Number.isInteger(keyVersion) || keyVersion < 0 || !Number.isSafeInteger(keyVersion)) {
    throw new Error(
      `bundle: ${label} keyVersion must be a non-negative safe integer; got "${keyVersionStr}"`
    );
  }
}
function loadTrustAnchorBundle(path, maxBytes) {
  const opts = maxBytes !== void 0 ? { maxBytes, label: "bundle file" } : { label: "bundle file" };
  const text = readBoundedFileText(path, opts);
  const parsed = JSON.parse(text);
  if (typeof parsed !== "object" || parsed === null) {
    throw new Error("bundle: root must be an object");
  }
  const json = parsed;
  if (typeof json.bundleVersion !== "number" || !Number.isInteger(json.bundleVersion) || json.bundleVersion < 0) {
    throw new Error("bundle: bundleVersion must be a non-negative integer");
  }
  if (!Array.isArray(json.authorizedIssuers)) {
    throw new Error("bundle: authorizedIssuers must be an array");
  }
  const authorizedIssuers = json.authorizedIssuers.map((k, idx) => {
    if (typeof k.issuerId !== "string" || typeof k.keyVersion !== "number") {
      throw new Error(`bundle: authorizedIssuers[${String(idx)}] must be { issuerId: string, keyVersion: number }`);
    }
    if (k.issuerId.length === 0) {
      throw new Error(`bundle: authorizedIssuers[${String(idx)}].issuerId is empty`);
    }
    if (!Number.isInteger(k.keyVersion) || k.keyVersion < 0 || !Number.isSafeInteger(k.keyVersion)) {
      throw new Error(`bundle: authorizedIssuers[${String(idx)}].keyVersion must be a non-negative safe integer`);
    }
    return { issuerId: k.issuerId, keyVersion: k.keyVersion };
  });
  const publicKeysByKeyId = /* @__PURE__ */ new Map();
  for (const [keyIdStr, hex] of Object.entries(json.publicKeysByKeyId ?? {})) {
    validateKeyIdName(keyIdStr, `publicKeysByKeyId key "${keyIdStr}"`);
    if (typeof hex !== "string") {
      throw new Error(`bundle: publicKeysByKeyId[${keyIdStr}] must be a hex string or an SPKI "PUBLIC KEY" PEM string`);
    }
    let bytes2;
    if (looksLikePem(hex)) {
      try {
        bytes2 = parsePublicKeyPem(hex).bytes;
      } catch (err2) {
        throw new Error(`bundle: publicKeysByKeyId[${keyIdStr}] ${err2.message}`);
      }
    } else {
      bytes2 = hexToBytes(hex);
    }
    if (bytes2.length !== 32 && bytes2.length !== 65) {
      throw new Error(`bundle: publicKeysByKeyId[${keyIdStr}] must decode to 32 bytes (Ed25519) or 65 bytes (P-256 uncompressed point); got ${String(bytes2.length)}`);
    }
    if (bytes2.length === 65 && !p256IsValidPublicKey(bytes2)) {
      throw new Error(`bundle: publicKeysByKeyId[${keyIdStr}] is 65 bytes but not a valid uncompressed P-256 point (0x04 prefix, on the curve)`);
    }
    publicKeysByKeyId.set(keyIdStr, bytes2);
  }
  const revokedKeyIdsRaw = json.revokedKeyIds ?? void 0;
  if (revokedKeyIdsRaw !== void 0 && !Array.isArray(revokedKeyIdsRaw)) {
    throw new Error("bundle: revokedKeyIds must be an array if present");
  }
  if (revokedKeyIdsRaw !== void 0) {
    for (let i = 0; i < revokedKeyIdsRaw.length; i++) {
      validateKeyIdName(revokedKeyIdsRaw[i], `revokedKeyIds[${String(i)}]`);
    }
  }
  return {
    bundleVersion: json.bundleVersion,
    authorizedIssuers,
    publicKeysByKeyId,
    ...revokedKeyIdsRaw !== void 0 ? { revokedKeyIds: new Set(revokedKeyIdsRaw) } : {}
  };
}

// src/commands/verify.ts
var SPECS4 = [
  { name: "--replay-state", required: false, takesValue: true, description: "path of a file-backed replay-state file; turns the replay axis on (default mode: strict)" },
  { name: "--replay-mode", required: false, takesValue: true, description: "replay mode: strict | inspect | legacy (needs --replay-state for strict)" },
  { name: "--stream-id", required: false, takesValue: true, description: "expected stream id; verification fails if the receipt carries another" },
  { name: "--receipt-kind", required: false, takesValue: true, description: "expected receipt kind; verification fails if the receipt carries another" },
  { name: "--chain-mode", required: false, takesValue: true, description: "chain mode for one receipt: strict | genesis | legacy" },
  { name: "--prev-hash", required: false, takesValue: true, description: "trusted predecessor receipt content hash (64 hex chars) for --chain-mode strict" },
  { name: "--bundle", required: true, takesValue: true, description: "path to trust-anchor bundle JSON" },
  { name: "--signer-key-id", required: true, takesValue: true, description: 'signer key id, "<issuerId>:<keyVersion>"' },
  { name: "--json", required: false, takesValue: false, description: "emit machine-readable JSON instead of a table" },
  { name: "--max-bytes", required: false, takesValue: true, description: `max bytes per file read (default: ${String(DEFAULT_MAX_BYTES)})` }
];
function showHelp4() {
  console.log(
    formatHelp(
      "blackbox verify <envelope-file> [options]",
      SPECS4,
      "Verify a COSE_Sign1 envelope against a trust-anchor bundle (seven separated verdict axes: cryptographic / semantic / authorization / temporal / revocation / replay / chain; replay and chain print not_evaluated unless their flags are given)."
    )
  );
}
function parseSignerKeyId(s) {
  const lastColon = s.lastIndexOf(":");
  if (lastColon === -1) {
    throw new Error(`--signer-key-id must be "<issuerId>:<keyVersion>"; got "${s}"`);
  }
  const issuerId = s.slice(0, lastColon);
  if (issuerId.length === 0) {
    throw new Error(`--signer-key-id issuerId is empty in "${s}"`);
  }
  const keyVersionStr = s.slice(lastColon + 1);
  if (!/^[0-9]+$/.test(keyVersionStr)) {
    throw new Error(`--signer-key-id keyVersion must be a base-10 non-negative integer; got "${keyVersionStr}"`);
  }
  const keyVersion = Number(keyVersionStr);
  if (!Number.isInteger(keyVersion) || keyVersion < 0 || !Number.isSafeInteger(keyVersion)) {
    throw new Error(`--signer-key-id keyVersion must be a non-negative safe integer; got "${keyVersionStr}"`);
  }
  return { issuerId, keyVersion };
}
function runVerify(argv) {
  let args;
  try {
    args = parseArgs(argv, SPECS4);
  } catch (err2) {
    if (err2 instanceof ArgsError) {
      console.error(`error: ${err2.message}`);
      console.error("");
      showHelp4();
      return 2;
    }
    throw err2;
  }
  if (args.flags.has("--help")) {
    showHelp4();
    return 0;
  }
  try {
    if (args.positional.length !== 1) {
      throw new ArgsError("verify requires exactly one positional argument: <envelope-file>");
    }
    const envelopePath = args.positional[0];
    const bundlePath = flagValue(args, "--bundle");
    const signerKeyId = parseSignerKeyId(flagValue(args, "--signer-key-id"));
    const json = hasFlag(args, "--json");
    const maxBytes = parseMaxBytesFlag(flagValue(args, "--max-bytes"));
    const envelopeBytes = new Uint8Array(
      readBoundedFile(envelopePath, { maxBytes, label: "envelope file" })
    );
    const bundle = loadTrustAnchorBundle(bundlePath, maxBytes);
    const replayState = flagValue(args, "--replay-state");
    const replayModeFlag = flagValue(args, "--replay-mode");
    const streamIdFlag = flagValue(args, "--stream-id");
    const kindFlag = flagValue(args, "--receipt-kind");
    const chainModeFlag = flagValue(args, "--chain-mode");
    const prevHashFlag = flagValue(args, "--prev-hash");
    const anyContextFlag = [replayState, replayModeFlag, streamIdFlag, kindFlag, chainModeFlag, prevHashFlag].some((v) => v !== void 0);
    let result;
    if (!anyContextFlag) {
      result = verifyAttestation(envelopeBytes, signerKeyId, bundle);
    } else {
      let replayMode;
      if (replayModeFlag !== void 0) {
        if (replayModeFlag !== "strict" && replayModeFlag !== "inspect" && replayModeFlag !== "legacy") {
          throw new ArgsError(`--replay-mode must be strict, inspect or legacy; got "${replayModeFlag}"`);
        }
        replayMode = replayModeFlag;
      } else if (replayState !== void 0) {
        replayMode = "strict";
      }
      let chainMode;
      if (chainModeFlag !== void 0) {
        if (chainModeFlag !== "strict" && chainModeFlag !== "genesis" && chainModeFlag !== "legacy") {
          throw new ArgsError(`--chain-mode must be strict, genesis or legacy; got "${chainModeFlag}"`);
        }
        chainMode = chainModeFlag;
      }
      let trustedPrev;
      if (prevHashFlag !== void 0) {
        trustedPrev = hexToBytes(prevHashFlag);
        if (trustedPrev.length !== 32) throw new ArgsError(`--prev-hash must be 64 hex characters (32 bytes); got ${String(trustedPrev.length)} bytes`);
      }
      if (streamIdFlag !== void 0 || kindFlag !== void 0) {
        const headers = parseProtectedHeaders(parseEnvelope(envelopeBytes).protectedHeaders);
        if (streamIdFlag !== void 0 && headers.streamId !== streamIdFlag) {
          throw new Error(`--stream-id mismatch: receipt carries ${headers.streamId === void 0 ? "no stream id" : `"${headers.streamId}"`}`);
        }
        if (kindFlag !== void 0 && headers.receiptKind !== kindFlag) {
          throw new Error(`--receipt-kind mismatch: receipt carries ${headers.receiptKind === void 0 ? "no receipt kind" : `"${headers.receiptKind}"`}`);
        }
      }
      const context = {
        ...replayState !== void 0 ? { replayTracker: createFileBackedReplayTracker(replayState) } : {},
        ...replayMode !== void 0 ? { replayMode } : {},
        ...chainMode !== void 0 ? { chainMode } : {},
        ...trustedPrev !== void 0 ? { trustedPrevChainHeadHash: trustedPrev } : {}
      };
      result = verifyAttestation(envelopeBytes, signerKeyId, bundle, context);
    }
    if (json) {
      console.log(
        JSON.stringify(
          {
            composite: result.composite,
            axes: result.axes,
            perAxisErrors: result.perAxisErrors
          },
          null,
          2
        )
      );
    } else {
      const notEvaluated = ["replay", "chain"].filter((a) => result.axes[a] === "not_evaluated");
      console.log(`composite: ${result.composite ? "PASS" : "FAIL"}${notEvaluated.length > 0 ? ` (not evaluated: ${notEvaluated.join(", ")})` : ""}`);
      console.log("note: verifying is not authorizing. Only the Blackbox gate allows an action.");
      if (result.axes.replay !== true && result.axes.replay !== false) {
        console.log("REPLAY NOT EVALUATED: no replay state was checked, so this result does not show the receipt was not used before; it is not an authorization to execute an action.");
      }
      console.log("");
      console.log("  axis            | verdict");
      console.log("  ----------------+--------");
      const axisOrder = [
        "cryptographic",
        "semantic",
        "authorization",
        "temporal",
        "revocation",
        "replay",
        "chain"
      ];
      for (const axis of axisOrder) {
        const ok = result.axes[axis];
        let label;
        if (ok === true) label = "pass";
        else if (ok === false) label = "FAIL";
        else label = "not_evaluated";
        console.log(`  ${axis.padEnd(15)} | ${label}`);
      }
      if (result.perAxisErrors.length > 0) {
        console.log("");
        console.log("errors:");
        for (const e of result.perAxisErrors) {
          console.log(`  [${e.axis}] ${e.code}: ${e.message}`);
        }
      }
    }
    return result.composite ? 0 : 1;
  } catch (err2) {
    if (err2 instanceof ArgsError) {
      console.error(`error: ${err2.message}`);
      console.error("");
      showHelp4();
      return 2;
    }
    console.error(`error: ${err2.message}`);
    return 1;
  }
}

// src/cli.ts
function printTopLevelHelp() {
  console.log(`Usage: blackbox <command> [options]

Commands:
  sign     Issue a signed COSE_Sign1 attestation over a payload file
  verify   Verify a COSE_Sign1 envelope against a trust-anchor bundle
  inspect  Inspect a COSE_Sign1 envelope's structure (no cryptographic verification)
  cosign   Append a cosigner signature to an existing COSE_Sign multi-signer envelope

Run 'blackbox <command> --help' for command-specific options.`);
}
function main() {
  const argv = process.argv.slice(2);
  const cmd = argv[0];
  const rest = argv.slice(1);
  switch (cmd) {
    case "sign":
      return runSign(rest);
    case "verify":
      return runVerify(rest);
    case "inspect":
      return runInspect(rest);
    case "cosign":
      return runCosign(rest);
    case "--help":
    case "-h":
    case void 0:
      printTopLevelHelp();
      return 0;
    default:
      console.error(`error: unknown command '${cmd}'`);
      console.error("");
      printTopLevelHelp();
      return 2;
  }
}
try {
  process.exit(main());
} catch (err2) {
  console.error(`unhandled error: ${err2.message}`);
  process.exit(1);
}
/*! Bundled license information:

@noble/ed25519/index.js:
  (*! noble-ed25519 - MIT License (c) 2019 Paul Miller (paulmillr.com) *)

@noble/hashes/esm/utils.js:
  (*! noble-hashes - MIT License (c) 2022 Paul Miller (paulmillr.com) *)
*/
