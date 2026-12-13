// SPDX-License-Identifier: Apache-2.0
// COSE_Sign1 (single-signer) and COSE_Sign (multi-signer) envelopes per
// RFC 9052 §4. COSE_Encrypt0, COSE_Encrypt, COSE_Mac0, COSE_Mac, and COSE
// countersignature per RFC 9338 are all forbidden.
//
// Detached payload mode is also forbidden — the payload MUST be embedded in
// the envelope (carrier for replay-resistance metadata).
//
// Verifier symmetry: the parse → Sig_structure reconstruction path
// is deterministic and pure. Issuer and external verifier construct the
// signed-bytes preimage identically.
//
// The two envelope formats share the same body protected-header schema
// (issuer_id, key_version, nonce, counter, timestamp, bundle_version, plus
// the optional stream_id / receipt_kind / prev_hash extensions). The COSE_Sign
// envelope adds a `signatures` array whose entries each carry a per-signer
// protected-header map (`alg`, `issuer_id`, `key_version`) and a 64-byte
// Ed25519 signature over the multi-signer Sig_structure.

import { decode, encodeDeterministic } from "./cbor.ts";
import type { CborKey, CborValue } from "./cbor.ts";
import type { AttestationEnvelope } from "./types.ts";

/**
 * Error raised when `parseCoseSign1` or `parseProtectedHeaders` rejects an
 * envelope. Carries a human-readable message describing the rejection class
 * (wrong CBOR shape, unsupported algorithm, missing required label, etc.).
 * The verifier path catches this and surfaces `ENVELOPE_PARSE_FAILED` or
 * `PROTECTED_HEADERS_PARSE_FAILED` rather than re-throwing.
 */
export class CoseSign1ParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CoseSign1ParseError";
  }
}

/**
 * Error raised when issuance is refused (a public issuance entrypoint, or the exported protected-header builder asked to emit a
 * header without stream_id). Defined here, not in issuer.ts, so that this module can throw it without an import cycle (issuer.ts
 * imports cose.ts); issuer.ts re-exports it unchanged (rule R8-ROW11-FIX-1, Owner decision under ruling A1, 10 Dec 2026).
 */
export class IssuanceError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "IssuanceError";
  }
}

// Protected-header label set per the attestation binding.
// COSE-standard integer label `1` (alg) is reserved per IANA COSE registry.
// Custom text-string labels are used for attestation metadata.

export const ALG_LABEL = 1;
/**
 * COSE algorithm identifier for EdDSA (Ed25519) per RFC 8152 / 9053.
 *
 * Single-signer receipts accept `EDDSA_ALG`, `ES256_ALG` and `ESP256_ALG`; a receipt whose
 * protected-header `alg` is none of these fails the semantic axis. Multi-signer (COSE_Sign)
 * receipts accept the same three in each signer's sign_protected map; the body protected-header
 * `alg` must equal the body issuer's own signer alg.
 */
export const EDDSA_ALG = -8;
/**
 * COSE algorithm identifier for ECDSA with P-256 and SHA-256 ("ES256", RFC 9053 section 2.1).
 * Accepted for COSE_Sign1 receipts and, per signer, in COSE_Sign receipts.
 * The signature is the raw 64-byte r||s form; the verifier key is a 65-byte SEC1 uncompressed point.
 */
export const ES256_ALG = -7;
/**
 * COSE algorithm identifier "ESP256" (ECDSA using P-256 and SHA-256, fully specified; RFC 9864).
 * Same curve, hash and signature form as ES256. Accepted so that receipts from signers that
 * emit the fully specified identifier verify.
 */
export const ESP256_ALG = -9;

/** The classical algorithms: accepted in single-signer receipts and, per signer, in multi-signer (COSE_Sign) receipts. */
export const RECEIPT_ALGS: ReadonlyArray<number> = [EDDSA_ALG, ES256_ALG, ESP256_ALG];

export function isEcdsaP256Alg(alg: number): boolean {
  return alg === ES256_ALG || alg === ESP256_ALG;
}

/**
 * ML-DSA (FIPS 204) COSE algorithm identifiers as named in draft-ietf-cose-dilithium: ML-DSA-44 -48, ML-DSA-65 -49,
 * ML-DSA-87 -50. Accepted ONLY in single-signer COSE_Sign1 receipts (GREEN-2 #35a; docs/ML-DSA-RECEIPTS.md), never in
 * a multi-signer COSE_Sign signer block. Signing bytes: pure ML-DSA (external interface, FIPS 204 Algorithm 2) over the
 * same Sig_structure as every other receipt, with the empty context string. HashML-DSA (pre-hash) is not supported.
 * This package holds no ML-DSA implementation: the verifier needs `VerificationContext.mlDsaVerifier`
 * (the pinned one is in @blackbox/pqsig) and refuses an ML-DSA receipt without it.
 */
export const ML_DSA_44_ALG = -48;
export const ML_DSA_65_ALG = -49;
export const ML_DSA_87_ALG = -50;
export const ML_DSA_ALGS: ReadonlyArray<number> = [ML_DSA_44_ALG, ML_DSA_65_ALG, ML_DSA_87_ALG];
/** FIPS 204 Table 2 sizes in bytes, per COSE algorithm identifier. */
export const ML_DSA_SIZES: ReadonlyMap<number, { readonly name: string; readonly publicKey: number; readonly signature: number }> = new Map([
  [ML_DSA_44_ALG, { name: "ML-DSA-44", publicKey: 1312, signature: 2420 }],
  [ML_DSA_65_ALG, { name: "ML-DSA-65", publicKey: 1952, signature: 3309 }],
  [ML_DSA_87_ALG, { name: "ML-DSA-87", publicKey: 2592, signature: 4627 }],
]);
export function isMlDsaAlg(alg: number): boolean {
  return ML_DSA_SIZES.has(alg);
}
/**
 * Algorithms a single-signer COSE_Sign1 receipt may name in its protected header. Written out (not spread from RECEIPT_ALGS and
 * ML_DSA_ALGS) so that a bundle that does not use it can drop it: the referee kit file's pinned bytes must not change.
 */
export const SINGLE_SIGNER_RECEIPT_ALGS: ReadonlyArray<number> = [EDDSA_ALG, ES256_ALG, ESP256_ALG, ML_DSA_44_ALG, ML_DSA_65_ALG, ML_DSA_87_ALG];

/** The signature length the algorithm fixes: 64 bytes for EdDSA / ES256 / ESP256, the FIPS 204 size for ML-DSA. */
export function signatureLengthForAlg(alg: number): number {
  return ML_DSA_SIZES.get(alg)?.signature ?? 64;
}

// Reads `alg` from protected-header bytes without validating the rest; null when it cannot be read.
function peekAlg(protectedBytes: Uint8Array): number | null {
  try {
    const m = decode(protectedBytes);
    if (!(m instanceof Map)) return null;
    const a = m.get(ALG_LABEL);
    return typeof a === "number" && Number.isInteger(a) ? a : null;
  } catch {
    return null;
  }
}

export const LABEL_ISSUER_ID = "issuer_id";
export const LABEL_KEY_VERSION = "key_version";
export const LABEL_NONCE = "nonce";
export const LABEL_COUNTER = "counter";
export const LABEL_TIMESTAMP = "timestamp";
export const LABEL_BUNDLE_VERSION = "bundle_version";
// Optional protected-header labels for replay scope + receipt kind.
// Legacy receipts produced before the replay-axis surface existed may omit
// these; new receipts include them when streamId is supplied.
/** Protected-header text label for the replay-axis stream identifier. */
export const LABEL_STREAM_ID = "stream_id";
/** Protected-header text label for the optional receipt-kind discriminator. */
export const LABEL_RECEIPT_KIND = "receipt_kind";
// Optional protected-header label for chain linkage. Holds the 32-byte
// receiptContentHash of the cryptographic predecessor, or explicit CBOR null
// to mark a genesis receipt. Absent (key not present) and explicit null both
// normalize to canonical CBOR null in the chainCommitment used for hashing.
/**
 * Protected-header text label carrying the chain-axis predecessor link.
 * The value is the 32-byte `receiptContentHash` of the prior receipt in
 * the chain, or explicit CBOR null on a genesis receipt.
 */
export const LABEL_PREV_HASH = "prev_hash";

// Expected byte length of a prev_hash byte string. Tracks the
// receiptContentHash output (SHA-256 = 32 bytes).
const PREV_HASH_BYTE_LENGTH = 32;

export interface ProtectedHeaders {
  readonly alg: number;
  readonly issuerId: string;
  readonly keyVersion: number;
  readonly nonce: Uint8Array;
  readonly counter: bigint;
  readonly timestamp: string;
  readonly bundleVersion: number;
  // Optional fields — pre-replay-axis receipts omit these. The explicit
  // `| undefined` accommodates the project's `exactOptionalPropertyTypes`
  // setting so callers may forward `{ streamId: maybeUndefined }`.
  readonly streamId?: string | undefined;
  readonly receiptKind?: string | undefined;
  // Optional chain predecessor link.
  //   undefined → key not present in the protected-header map (legacy / genesis)
  //   null      → key present with CBOR null (explicit genesis marker)
  //   bytes     → concrete 32-byte predecessor receiptContentHash
  // Absent and explicit-null normalize identically for chainCommitment hashing.
  readonly prevHash?: Uint8Array | null | undefined;
}

function readMap(value: CborValue, context: string): ReadonlyMap<CborKey, CborValue> {
  if (!(value instanceof Map)) {
    throw new CoseSign1ParseError(`${context}: expected CBOR map`);
  }
  return value;
}

function readBytes(value: CborValue | undefined, context: string): Uint8Array {
  if (!(value instanceof Uint8Array)) {
    throw new CoseSign1ParseError(`${context}: expected byte string`);
  }
  return value;
}

function readText(value: CborValue | undefined, context: string): string {
  if (typeof value !== "string") {
    throw new CoseSign1ParseError(`${context}: expected text string`);
  }
  return value;
}

import { requireVersion } from "./version-range.ts";

function readUint(value: CborValue | undefined, context: string): bigint {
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

// GREEN-11 Item 7a (O1, G10-6): a key_version is read as an exact JavaScript number. A value above Number.MAX_SAFE_INTEGER
// (2^53 - 1) cannot be represented exactly, so Number() would round it and two different header values could compare equal
// with a signer key id. Such a value is REJECTED at parse, with the parser's own error class.
// GREEN-12 Item 4 (C11-d): the same rule for bundle_version, through the ONE shared validator (version-range.ts): the CBOR
// integer is checked as a bigint BEFORE any Number() conversion; a negative value or a non-integer is refused with the caller's
// error class (before, readUint threw CoseSign1ParseError even inside sign_protected).
function readKeyVersion(value: CborValue | undefined, context: string, ErrorClass: new (message: string) => Error): number {
  if (typeof value === "number" || typeof value === "bigint") return requireVersion(context, value, ErrorClass);
  throw new ErrorClass(`${context}: expected integer`);
}

function readInt(value: CborValue | undefined, context: string): number {
  if (typeof value === "number" && Number.isInteger(value)) return value;
  if (typeof value === "bigint") {
    if (value > BigInt(Number.MAX_SAFE_INTEGER) || value < BigInt(Number.MIN_SAFE_INTEGER)) {
      throw new CoseSign1ParseError(`${context}: integer out of safe range`);
    }
    return Number(value);
  }
  throw new CoseSign1ParseError(`${context}: expected integer`);
}

// C8: the label sets of the two closed protected-header maps in SCHEMA.cddl.
const BODY_PROTECTED_LABELS: ReadonlySet<CborKey> = new Set<CborKey>([
  ALG_LABEL,
  LABEL_ISSUER_ID,
  LABEL_KEY_VERSION,
  LABEL_NONCE,
  LABEL_COUNTER,
  LABEL_TIMESTAMP,
  LABEL_BUNDLE_VERSION,
  LABEL_STREAM_ID,
  LABEL_RECEIPT_KIND,
  LABEL_PREV_HASH,
]);
const SIGNER_PROTECTED_LABELS: ReadonlySet<CborKey> = new Set<CborKey>([ALG_LABEL, LABEL_ISSUER_ID, LABEL_KEY_VERSION]);

// Rejects any label outside the closed set. RFC 9052 would let an unknown label
// be ignored unless listed in "crit"; this profile defines closed maps, so an
// unknown label (including "crit" itself, label 2) is a schema violation.
function rejectUnknownLabels(
  map: ReadonlyMap<CborKey, CborValue>,
  allowed: ReadonlySet<CborKey>,
  what: string,
  ErrorClass: new (message: string) => Error,
): void {
  for (const k of map.keys()) {
    if (!allowed.has(k)) {
      throw new ErrorClass(`unknown ${what} label ${typeof k === "string" ? k : String(k)} (closed schema per SCHEMA.cddl)`);
    }
  }
}

/**
 * Decode and validate a COSE_Sign1 protected-header byte string.
 *
 * The input is canonical-CBOR-decoded and read as a map. Validates that
 * `alg` is `EDDSA_ALG`, `ES256_ALG` or `ESP256_ALG`, `nonce` is 16 bytes, and the substrate-bound text
 * labels (`issuer_id`, `key_version`, `counter`, `timestamp`,
 * `bundle_version`) are present and well-typed. Optional labels
 * (`stream_id`, `receipt_kind`, `prev_hash`) are validated when present.
 *
 * Throws `CoseSign1ParseError` with a class-specific message on any
 * structural failure.
 *
 * @example
 * const env = parseCoseSign1(receiptBytes);
 * const headers = parseProtectedHeaders(env.protectedHeaders);
 * // headers.issuerId, headers.nonce, headers.counter, headers.timestamp
 */
export function parseProtectedHeaders(protectedBytes: Uint8Array): ProtectedHeaders {
  let decoded: CborValue;
  try {
    decoded = decode(protectedBytes);
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    throw new CoseSign1ParseError(`protected headers CBOR decode failed: ${reason}`);
  }
  const map = readMap(decoded, "protected headers");
  // C8: closed schema (SCHEMA.cddl body-protected-headers-map has no `* key => any`
  // member; THREAT-MODEL "Schema validation": unknown keys are rejected).
  rejectUnknownLabels(map, BODY_PROTECTED_LABELS, "protected-header", CoseSign1ParseError);

  const alg = readInt(map.get(ALG_LABEL), "alg label");
  if (!SINGLE_SIGNER_RECEIPT_ALGS.includes(alg)) {
    throw new CoseSign1ParseError(
      `unsupported alg ${String(alg)} — the substrate binds EdDSA (-8), ES256 (-7) and ESP256 (-9) only, plus ML-DSA-44/65/87 (-48/-49/-50) on single-signer receipts`,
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

  // Optional fields — present only on receipts produced after the replay-axis
  // surface landed.
  const streamIdRaw = map.get(LABEL_STREAM_ID);
  const streamId = streamIdRaw === undefined ? undefined : readText(streamIdRaw, "stream_id");
  // R-8 verifier half (Owner ruling A1, 5 Dec 2026): the verifier's "carries a stream_id" predicate matches the issuer's. A present
  // stream_id that is empty OR whitespace-only is a schema failure (semantic axis), never a stream and never legacy.
  if (streamId !== undefined && streamId.trim().length === 0) {
    throw new CoseSign1ParseError("stream_id must be a non-empty text string that is not whitespace-only when present");
  }
  const receiptKindRaw = map.get(LABEL_RECEIPT_KIND);
  const receiptKind = receiptKindRaw === undefined ? undefined : readText(receiptKindRaw, "receipt_kind");
  if (receiptKind !== undefined && receiptKind.length === 0) {
    throw new CoseSign1ParseError("receipt_kind must be a non-empty text string when present");
  }

  // prev_hash is tri-state: absent (undefined), explicit null (genesis marker),
  // or 32-byte byte string (concrete predecessor link). Non-32-byte byte
  // strings or other types are rejected as malformed at this layer; the
  // verifier attributes such failures to the semantic axis via the existing
  // PROTECTED_HEADERS_PARSE_FAILED route.
  const hasPrevHash = map.has(LABEL_PREV_HASH);
  let prevHash: Uint8Array | null | undefined;
  if (!hasPrevHash) {
    prevHash = undefined;
  } else {
    const raw = map.get(LABEL_PREV_HASH);
    if (raw === null) {
      prevHash = null;
    } else if (raw instanceof Uint8Array) {
      if (raw.length !== PREV_HASH_BYTE_LENGTH) {
        throw new CoseSign1ParseError(
          `prev_hash must be ${String(PREV_HASH_BYTE_LENGTH)} bytes when present as a byte string; got ${String(raw.length)}`,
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
    prevHash,
  };
}

/**
 * Encode a `ProtectedHeaders` value to canonical CBOR bytes for inclusion in
 * a COSE_Sign1 envelope.
 *
 * The encoding is RFC 8949 §4.2.1 deterministic. Map key ordering is fixed
 * (length-then-bytewise canonical), so an issuer and an external verifier
 * always produce byte-identical protected-header bytes for the same input.
 *
 * @example
 * const protectedBytes = buildProtectedHeadersBytes({
 *   alg: EDDSA_ALG,
 *   issuerId: "issuer-a",
 *   keyVersion: 0,
 *   nonce: new Uint8Array(16),
 *   counter: 0n,
 *   timestamp: "2026-01-01T00:00:00Z",
 *   bundleVersion: 1,
 * });
 */
export function buildProtectedHeadersBytes(headers: ProtectedHeaders): Uint8Array {
  // ORDER GROUP 1, S8-28 (a): the EXPORTED builder requires a stream ID ("New receipts require stream_id"). It refuses an absent
  // value, as the permissive builder below already refuses an empty one. The S8-28 promise itself is enforced by the VERIFIER, not
  // by any builder: a receipt with no stream_id is legacy and is never a replay pass (verifier.ts :639 strict false, :647
  // not_evaluated), however it was built, including CBOR built by hand.
  // R-8 row 11 (rule R8-ROW11-FIX-1, Owner decision under ruling A1, 10 Dec 2026): the refusal is an issuance refusal, like every
  // other core issuance entrypoint. Same message; the other builder refusals below keep CoseSign1ParseError.
  if (typeof headers.streamId !== "string") {
    throw new IssuanceError("stream_id is required on every new receipt (S8-28); the builder that can emit a legacy shape is internal");
  }
  return buildProtectedHeadersBytesPermissive(headers);
}

/**
 * INTERNAL (S8-28 (a)): the permissive builder, which emits stream_id only when supplied and so can write a legacy-shaped header.
 * Re-exported only from ./internal.ts, which the package exports map does not list. A caller can never declare itself legacy
 * (option (b) was rejected): only in-package code that must reproduce or issue legacy-shaped bytes reaches this.
 */
export function buildProtectedHeadersBytesPermissive(headers: ProtectedHeaders): Uint8Array {
  if (!SINGLE_SIGNER_RECEIPT_ALGS.includes(headers.alg)) {
    throw new CoseSign1ParseError(`only EdDSA (${String(EDDSA_ALG)}), ES256 (${String(ES256_ALG)}) and ESP256 (${String(ESP256_ALG)}) supported, plus ML-DSA-44/65/87 (-48/-49/-50) on single-signer receipts; got ${String(headers.alg)}`);
  }
  if (headers.nonce.length !== 16) {
    throw new CoseSign1ParseError(`nonce must be exactly 16 bytes`);
  }
  // GREEN-12 Item 4: the builder refuses what the parser would refuse (one shared validator); before, it checked neither.
  requireVersion("key_version", headers.keyVersion, CoseSign1ParseError);
  requireVersion("bundle_version", headers.bundleVersion, CoseSign1ParseError);
  const map = new Map<CborKey, CborValue>();
  map.set(ALG_LABEL, headers.alg);
  map.set(LABEL_ISSUER_ID, headers.issuerId);
  map.set(LABEL_KEY_VERSION, headers.keyVersion);
  map.set(LABEL_NONCE, headers.nonce);
  map.set(LABEL_COUNTER, headers.counter);
  map.set(LABEL_TIMESTAMP, headers.timestamp);
  map.set(LABEL_BUNDLE_VERSION, headers.bundleVersion);
  // Emit optional fields only when supplied; preserves byte-identical
  // legacy receipts for callers that omit them.
  if (headers.streamId !== undefined) {
    if (headers.streamId.trim().length === 0) { // R-8: the builder refuses what the parser refuses
      throw new CoseSign1ParseError("stream_id must be a non-empty text string that is not whitespace-only when present");
    }
    map.set(LABEL_STREAM_ID, headers.streamId);
  }
  if (headers.receiptKind !== undefined) {
    if (headers.receiptKind.length === 0) {
      throw new CoseSign1ParseError("receipt_kind must be a non-empty text string when present");
    }
    map.set(LABEL_RECEIPT_KIND, headers.receiptKind);
  }
  // prev_hash: emit only when the caller distinguished between absent and
  // explicit-null. `undefined` → key not emitted (legacy / implicit-genesis
  // byte-identical with legacy receipts). `null` → emit CBOR null
  // (explicit genesis marker). Concrete bytes → emit byte string after length
  // validation.
  if (headers.prevHash !== undefined) {
    if (headers.prevHash === null) {
      map.set(LABEL_PREV_HASH, null);
    } else {
      if (headers.prevHash.length !== PREV_HASH_BYTE_LENGTH) {
        throw new CoseSign1ParseError(
          `prev_hash must be ${String(PREV_HASH_BYTE_LENGTH)} bytes when supplied as a byte string; got ${String(headers.prevHash.length)}`,
        );
      }
      map.set(LABEL_PREV_HASH, headers.prevHash);
    }
  }
  return encodeDeterministic(map);
}

/**
 * Parse a serialized COSE_Sign1 envelope into its component parts.
 *
 * The envelope must be a canonical-CBOR-encoded 4-element array of
 * `[protected_bytes, unprotected_map, payload, signature]` per RFC 9052
 * §4.2. Validates structural shape and signature length (64 bytes).
 *
 * Throws `CoseSign1ParseError` on any structural failure. Does not perform
 * cryptographic verification — that is the cryptographic axis's job.
 *
 * @example
 * const env = parseCoseSign1(receiptBytes);
 * // env.protectedHeaders, env.payload, env.signature
 */
export type CoseSign1TagPolicy = "untagged-only" | "tagged-or-untagged" | "tagged-only";

/** CBOR tag 18 head byte (major type 6, additional info 18): RFC 9052 section 4.2 COSE_Sign1 tag. */
const COSE_SIGN1_TAG18_HEAD = 0xd2;

export function parseCoseSign1(
  bytes: Uint8Array,
  // The union is written out here (not the CoseSign1TagPolicy alias) so that the public declaration of
  // parseCoseSign1 does not depend on a package-internal type (API closure gate). Same type, same behaviour.
  options?: { readonly tagPolicy?: "untagged-only" | "tagged-or-untagged" | "tagged-only" },
): AttestationEnvelope {
  // R repair B.1: named wire profile. Default "untagged-only" preserves the
  // earlier behavior; the tag is never silently accepted.
  const policy: CoseSign1TagPolicy = options?.tagPolicy ?? "untagged-only";
  const tagged = bytes.length > 0 && bytes[0] === COSE_SIGN1_TAG18_HEAD;
  if (tagged && policy === "untagged-only") {
    throw new CoseSign1ParseError("COSE_Sign1 tag 18 present but this context requires an untagged envelope");
  }
  if (!tagged && policy === "tagged-only") {
    throw new CoseSign1ParseError("COSE_Sign1 tag 18 required in this context");
  }
  const body = tagged ? bytes.subarray(1) : bytes;
  let decoded: CborValue;
  try {
    decoded = decode(body);
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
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
  // The length is the one the protected-header alg fixes (64 unless the header names ML-DSA), so a signature of one
  // algorithm family never reaches the check of another.
  const sigAlg = peekAlg(protectedBytes);
  if (sigAlg !== null && isMlDsaAlg(sigAlg)) {
    const want = signatureLengthForAlg(sigAlg);
    if (signature.length !== want) {
      throw new CoseSign1ParseError(`signature must be ${String(want)} bytes (${ML_DSA_SIZES.get(sigAlg)!.name}); got ${String(signature.length)}`);
    }
  } else if (signature.length !== 64) {
    throw new CoseSign1ParseError(`signature must be 64 bytes (Ed25519); got ${String(signature.length)}`);
  }
  const unprotectedMap: ReadonlyMap<number | string, unknown> = new Map();
  return {
    protectedHeaders: protectedBytes,
    unprotectedHeaders: unprotectedMap,
    payload,
    signature,
  };
}

/**
 * Encode the canonical COSE_Sign1 envelope `[protected, {}, payload, signature]`.
 *
 * The unprotected header map is forced empty (substrate-bound). Throws
 * `CoseSign1ParseError` if `signature` is not 64 bytes. The output is
 * RFC 8949 §4.2.1 deterministic CBOR so issuer and verifier produce
 * byte-identical envelopes for the same input.
 *
 * @example
 * const sigInput = buildSigStructure(protectedBytes, payload);
 * const signature = ed25519Sign(sigInput, secretKey);
 * const envBytes = buildCoseSign1(protectedBytes, payload, signature);
 */
export function buildCoseSign1(
  protectedBytes: Uint8Array,
  payload: Uint8Array,
  signature: Uint8Array,
  options?: { readonly emitTag18?: boolean },
): Uint8Array {
  const sigAlg = peekAlg(protectedBytes);
  const want = sigAlg !== null && isMlDsaAlg(sigAlg) ? signatureLengthForAlg(sigAlg) : 64;
  if (signature.length !== want) {
    throw new CoseSign1ParseError(`signature must be ${String(want)} bytes; got ${String(signature.length)}`);
  }
  const array: ReadonlyArray<CborValue> = [protectedBytes, new Map<CborKey, CborValue>(), payload, signature];
  const encoded = encodeDeterministic(array);
  if (options?.emitTag18 !== true) return encoded;
  const tagged = new Uint8Array(encoded.length + 1);
  tagged[0] = COSE_SIGN1_TAG18_HEAD;
  tagged.set(encoded, 1);
  return tagged;
}

export const SIG_STRUCTURE_CONTEXT = "Signature1";

/**
 * Build the canonical Sig_structure for a COSE_Sign1 envelope per
 * RFC 9052 §4.4, using context `"Signature1"` and an empty external_aad.
 *
 * The returned bytes are what Ed25519 signs at issuance and what the
 * verifier reconstructs and re-verifies. Issuer-side and verifier-side
 * inputs to `ed25519Sign` / `ed25519Verify` are byte-identical because
 * the encoding is deterministic CBOR.
 *
 * @example
 * const sigInput = buildSigStructure(protectedBytes, payload);
 * const signature = ed25519Sign(sigInput, secretKey);
 */
export function buildSigStructure(protectedBytes: Uint8Array, payload: Uint8Array): Uint8Array {
  // Per RFC 9052 §4.4:
  //   Sig_structure = [context: tstr, body_protected: bstr, external_aad: bstr, payload: bstr]
  // The substrate uses no external_aad (empty byte string).
  const sigStructure: ReadonlyArray<CborValue> = [
    SIG_STRUCTURE_CONTEXT,
    protectedBytes,
    new Uint8Array(0),
    payload,
  ];
  return encodeDeterministic(sigStructure);
}

// =============================================================================
// COSE_Sign multi-signer envelope per RFC 9052 §4.1.
// =============================================================================
//
// Envelope shape:
//   COSE_Sign = [
//     body_protected   : bstr,            // serialized body protected headers
//     body_unprotected : { },             // empty CBOR map (substrate-bound)
//     payload          : bstr,            // attestation payload bytes
//     signatures       : [+ COSE_Signature]
//   ]
//
//   COSE_Signature = [
//     sign_protected   : bstr,            // serialized per-signer headers
//     sign_unprotected : { },             // empty CBOR map (substrate-bound)
//     signature        : bstr             // 64-byte Ed25519 signature
//   ]
//
// Per-signer Sig_structure per RFC 9052 §4.4 (context "Signature"):
//   Sig_structure = [
//     "Signature",
//     body_protected,
//     sign_protected,
//     external_aad,   // empty byte string; the substrate uses no external_aad
//     payload
//   ]

export const SIG_STRUCTURE_CONTEXT_MULTI = "Signature";

/**
 * Error raised by the multi-signer COSE_Sign parse / build path when an
 * envelope fails its structural contract (wrong CBOR shape, missing or
 * malformed signature blocks, unsupported algorithm in a per-signer
 * sign_protected map, etc.). Distinct from `CoseSign1ParseError` so a
 * caller can distinguish a wrong-envelope-class failure from a true
 * structural-shape failure.
 */
export class CoseSignParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CoseSignParseError";
  }
}

export interface SignerProtectedHeaders {
  readonly alg: number;
  readonly issuerId: string;
  readonly keyVersion: number;
}

export interface CoseSignatureBlock {
  readonly signProtectedHeaders: Uint8Array;
  readonly signUnprotectedHeaders: ReadonlyMap<number | string, unknown>;
  readonly signature: Uint8Array;
}

export interface MultiSignerAttestationEnvelope {
  readonly bodyProtectedHeaders: Uint8Array;
  readonly bodyUnprotectedHeaders: ReadonlyMap<number | string, unknown>;
  readonly payload: Uint8Array;
  readonly signatures: ReadonlyArray<CoseSignatureBlock>;
}

/**
 * Encode a per-signer sign_protected header map for a COSE_Sign envelope.
 *
 * The substrate-bound per-signer surface carries only `alg` (one of
 * `EDDSA_ALG`, `ES256_ALG`, `ESP256_ALG`), `issuer_id` (non-empty text), and `key_version` (non-negative
 * integer). Output is canonical CBOR. Throws `CoseSignParseError` on any
 * structural failure.
 *
 * @example
 * const signProtectedBytes = buildSignerProtectedHeadersBytes({
 *   alg: EDDSA_ALG,
 *   issuerId: "cosigner-1",
 *   keyVersion: 0,
 * });
 */
export function buildSignerProtectedHeadersBytes(h: SignerProtectedHeaders): Uint8Array {
  if (!RECEIPT_ALGS.includes(h.alg)) {
    throw new CoseSignParseError(
      `only EdDSA (${String(EDDSA_ALG)}), ES256 (${String(ES256_ALG)}) and ESP256 (${String(ESP256_ALG)}) supported in sign_protected; got ${String(h.alg)}`,
    );
  }
  if (h.issuerId.length === 0) {
    throw new CoseSignParseError("sign_protected issuer_id must be non-empty");
  }
  // GREEN-12 Item 4: the shared validator (before: no upper bound).
  requireVersion("sign_protected key_version", h.keyVersion, CoseSignParseError);
  const map = new Map<CborKey, CborValue>();
  map.set(ALG_LABEL, h.alg);
  map.set(LABEL_ISSUER_ID, h.issuerId);
  map.set(LABEL_KEY_VERSION, h.keyVersion);
  return encodeDeterministic(map);
}

/**
 * Decode and validate a per-signer sign_protected byte string from a
 * COSE_Sign envelope. Mirror of `buildSignerProtectedHeadersBytes`.
 *
 * Throws `CoseSignParseError` on unsupported `alg`, empty `issuer_id`, or
 * negative / non-integer `key_version`.
 *
 * @example
 * const env = parseCoseSign(envelopeBytes);
 * const signerHeaders = parseSignerProtectedHeaders(
 *   env.signatures[0].signProtectedHeaders,
 * );
 */
export function parseSignerProtectedHeaders(bytes: Uint8Array): SignerProtectedHeaders {
  let decoded: CborValue;
  try {
    decoded = decode(bytes);
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    throw new CoseSignParseError(`sign_protected CBOR decode failed: ${reason}`);
  }
  if (!(decoded instanceof Map)) {
    throw new CoseSignParseError("sign_protected: expected CBOR map");
  }
  const map = decoded;
  // C8: closed schema (SCHEMA.cddl signer-protected-headers-map).
  rejectUnknownLabels(map, SIGNER_PROTECTED_LABELS, "sign_protected", CoseSignParseError);
  const alg = readInt(map.get(ALG_LABEL), "sign_protected alg");
  if (!RECEIPT_ALGS.includes(alg)) {
    throw new CoseSignParseError(
      `unsupported sign_protected alg ${String(alg)} — the substrate binds EdDSA (-8), ES256 (-7) and ESP256 (-9) only`,
    );
  }
  const issuerId = readText(map.get(LABEL_ISSUER_ID), "sign_protected issuer_id");
  if (issuerId.length === 0) {
    throw new CoseSignParseError("sign_protected issuer_id must be non-empty");
  }
  const keyVersion = readKeyVersion(map.get(LABEL_KEY_VERSION), "sign_protected key_version", CoseSignParseError);
  return { alg, issuerId, keyVersion };
}

/**
 * Build the per-signer Sig_structure for a COSE_Sign envelope per
 * RFC 9052 §4.4, using context `"Signature"`, empty external_aad, and
 * the body's protected bytes plus this signer's sign_protected bytes plus
 * the shared payload.
 *
 * Each signer in a COSE_Sign envelope signs its own Sig_structure built
 * via this helper, so the per-signer signatures are independent and a
 * tampered single signature does not invalidate the others structurally.
 * The multi-signer verifier's composite is the AND of all per-signer
 * verdicts (n-of-n by locked design).
 *
 * @example
 * const sigInput = buildMultiSignerSigStructure(
 *   bodyProtectedBytes,
 *   signProtectedBytes,
 *   payload,
 * );
 * const signature = ed25519Sign(sigInput, signerSecretKey);
 */
export function buildMultiSignerSigStructure(
  bodyProtectedBytes: Uint8Array,
  signProtectedBytes: Uint8Array,
  payload: Uint8Array,
): Uint8Array {
  const sigStructure: ReadonlyArray<CborValue> = [
    SIG_STRUCTURE_CONTEXT_MULTI,
    bodyProtectedBytes,
    signProtectedBytes,
    new Uint8Array(0),
    payload,
  ];
  return encodeDeterministic(sigStructure);
}

/**
 * Encode a canonical COSE_Sign multi-signer envelope
 * `[body_protected, {}, payload, [+ COSE_Signature]]` per RFC 9052 §4.1.
 *
 * The body's unprotected header map is forced empty (substrate-bound).
 * Each entry in `signatures` is a 3-element CBOR array
 * `[sign_protected, {}, signature]`; the per-signer unprotected map is
 * also forced empty. Throws `CoseSignParseError` if any signature is not
 * 64 bytes. Output is deterministic CBOR.
 *
 * @example
 * const envBytes = buildCoseSign(bodyProtectedBytes, payload, [
 *   {
 *     signProtectedHeaders: signProtectedBytes,
 *     signUnprotectedHeaders: new Map(),
 *     signature: signerSignature,
 *   },
 * ]);
 */
export function buildCoseSign(
  bodyProtectedBytes: Uint8Array,
  payload: Uint8Array,
  signatures: ReadonlyArray<CoseSignatureBlock>,
): Uint8Array {
  if (signatures.length === 0) {
    throw new CoseSignParseError("COSE_Sign envelope requires at least one signer");
  }
  const sigArray: Array<CborValue> = [];
  for (let i = 0; i < signatures.length; i++) {
    const s = signatures[i] as CoseSignatureBlock;
    if (s.signature.length !== 64) {
      throw new CoseSignParseError(
        `signature[${String(i)}] must be 64 bytes (Ed25519); got ${String(s.signature.length)}`,
      );
    }
    if (s.signUnprotectedHeaders.size > 0) {
      throw new CoseSignParseError(
        `signature[${String(i)}] sign_unprotected must be empty; the substrate binds an empty unprotected map`,
      );
    }
    sigArray.push([s.signProtectedHeaders, new Map<CborKey, CborValue>(), s.signature]);
  }
  const array: ReadonlyArray<CborValue> = [
    bodyProtectedBytes,
    new Map<CborKey, CborValue>(),
    payload,
    sigArray,
  ];
  return encodeDeterministic(array);
}

/**
 * Parse a serialized COSE_Sign multi-signer envelope into its component
 * parts. Mirror of `buildCoseSign`.
 *
 * Validates the 4-element top-level array shape, the signatures array
 * shape, and each per-signer signature length (64 bytes). Throws
 * `CoseSignParseError` on any structural failure. Does not perform
 * cryptographic verification — that is `verifyMultiSignerReceipt`'s job.
 *
 * @example
 * const env = parseCoseSign(envelopeBytes);
 * // env.bodyProtectedHeaders, env.payload, env.signatures[i].signature
 */
export function parseCoseSign(bytes: Uint8Array): MultiSignerAttestationEnvelope {
  let decoded: CborValue;
  try {
    decoded = decode(bytes);
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    throw new CoseSignParseError(`envelope CBOR decode failed: ${reason}`);
  }
  if (!Array.isArray(decoded) || decoded.length !== 4) {
    throw new CoseSignParseError(
      "envelope must be a CBOR array of exactly 4 elements [body_protected, body_unprotected, payload, signatures]",
    );
  }
  const bodyProtectedBytes = readBytes(decoded[0], "envelope[0] body_protected");
  const bodyUnprotected = decoded[1];
  if (!(bodyUnprotected instanceof Map)) {
    throw new CoseSignParseError("envelope[1] body_unprotected must be a CBOR map");
  }
  if (bodyUnprotected.size > 0) {
    throw new CoseSignParseError(
      "the substrate binds an empty body_unprotected map; non-empty body_unprotected forbidden",
    );
  }
  const payload = readBytes(decoded[2], "envelope[2] payload");
  const sigsRaw = decoded[3];
  if (!Array.isArray(sigsRaw)) {
    throw new CoseSignParseError("envelope[3] signatures must be a CBOR array");
  }
  if (sigsRaw.length === 0) {
    throw new CoseSignParseError(
      "envelope[3] signatures must contain at least one COSE_Signature block",
    );
  }
  const signatures: Array<CoseSignatureBlock> = [];
  for (let i = 0; i < sigsRaw.length; i++) {
    const entry = sigsRaw[i];
    if (!Array.isArray(entry) || entry.length !== 3) {
      throw new CoseSignParseError(
        `envelope[3] signatures[${String(i)}] must be a 3-element COSE_Signature array [sign_protected, sign_unprotected, signature]`,
      );
    }
    const sp = readBytes(entry[0], `signatures[${String(i)}].sign_protected`);
    const su = entry[1];
    if (!(su instanceof Map)) {
      throw new CoseSignParseError(
        `signatures[${String(i)}].sign_unprotected must be a CBOR map`,
      );
    }
    if (su.size > 0) {
      throw new CoseSignParseError(
        `signatures[${String(i)}].sign_unprotected must be empty; the substrate binds an empty unprotected map`,
      );
    }
    const sig = readBytes(entry[2], `signatures[${String(i)}].signature`);
    if (sig.length !== 64) {
      throw new CoseSignParseError(
        `signatures[${String(i)}].signature must be 64 bytes (Ed25519); got ${String(sig.length)}`,
      );
    }
    signatures.push({
      signProtectedHeaders: sp,
      signUnprotectedHeaders: new Map<number | string, unknown>(),
      signature: sig,
    });
  }
  return {
    bodyProtectedHeaders: bodyProtectedBytes,
    bodyUnprotectedHeaders: new Map<number | string, unknown>(),
    payload,
    signatures,
  };
}
