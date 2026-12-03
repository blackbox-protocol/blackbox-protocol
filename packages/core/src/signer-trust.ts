// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol.
//
// W1g: two-tier Ed25519 signer trust.
//
//   OFFLINE ROOT  --signs-->  TRUST BUNDLE  --lists-->  RECEIPT SIGNER  --signs-->  receipt
//                                                                                    |
//   INDEPENDENT VERIFIER (configured root public key, out of band) ------------------+
//
// INTERNAL: this module is not exported from src/index.ts and is not part of the public API
// (API-STABILITY.md). It is reachable by relative import only.
//
// Encodings (normative for this module, policy "bb-ed25519-two-tier-1"):
//   - Key ID: lowercase hexadecimal (64 characters) of SHA-256 over the raw 32-byte Ed25519 public key.
//     No prefix, no DER/SPKI wrapping. Uppercase or any other form is rejected.
//   - Times: "YYYY-MM-DDTHH:MM:SSZ" (UTC, no fraction) inside the bundle. They are compared as fixed-width
//     strings; no clock is read by this module. The caller supplies `now`.
//   - Bundle payload: deterministic CBOR (RFC 8949 section 4.2.1, core encoder) of a closed map; see
//     `encodeTrustBundlePayload`. A payload whose bytes differ from the canonical re-encoding is rejected.
//   - Signed bundle: deterministic CBOR array [ "bb-signed-trust-bundle-1", payload: bstr, signature: bstr(64) ]
//     where signature = Ed25519(root, "BB-TRUST-BUNDLE-SIG-1" || 0x00 || payload).
//   - Receipt: core COSE_Sign1 (EdDSA). Protected header issuer_id = signer key ID, key_version = 0.
//
// Order of checks: the bundle signature is checked with the independently configured root key BEFORE the
// payload is decoded or its signer list is read. A root key carried in a bundle or receipt is never used.

import { cborDecode, cborEncodeDeterministic, ed25519Sign, ed25519Verify, sha256 } from "./primitives.ts";
import type { CborValue } from "./cbor.ts";
import { parseProtectedHeaders } from "./cose.ts";
import { parseEnvelope, verifyAttestation } from "./verifier.ts";
import type { KeyId, TrustAnchorBundle, VerificationContext, VerificationResult } from "./types.ts";

export const SIGNER_TRUST_POLICY_ID = "bb-ed25519-two-tier-1";
export const TRUST_BUNDLE_FORMAT = "bb-trust-bundle-1";
export const SIGNED_TRUST_BUNDLE_TAG = "bb-signed-trust-bundle-1";
const SIG_DOMAIN = new TextEncoder().encode("BB-TRUST-BUNDLE-SIG-1\u0000");

export type SignerTrustCode =
  | "ACCEPT"
  | "CONFIG_INVALID"
  | "ROOT_FINGERPRINT_MISMATCH"
  | "TRUST_BUNDLE_MISSING"
  | "TRUST_BUNDLE_MALFORMED"
  | "TRUST_BUNDLE_SIGNATURE_INVALID"
  | "TRUST_BUNDLE_ROOT_MISMATCH"
  | "TRUST_BUNDLE_POLICY_MISMATCH"
  | "TRUST_BUNDLE_NOT_YET_VALID"
  | "TRUST_BUNDLE_EXPIRED"
  | "TRUST_BUNDLE_ROLLBACK"
  | "REVOCATION_EVIDENCE_MISSING"
  | "REVOCATION_EVIDENCE_INVALID"
  | "SIGNER_KEY_ID_MISMATCH"
  | "RECEIPT_MALFORMED"
  | "RECEIPT_BUNDLE_VERSION_MISMATCH"
  | "UNKNOWN_SIGNER"
  | "SIGNER_REVOKED"
  | "SIGNER_NOT_YET_VALID"
  | "SIGNER_EXPIRED"
  | "RECEIPT_VERIFICATION_FAILED";

export interface TrustedSigner {
  readonly keyId: string;
  readonly publicKey: Uint8Array;
  readonly notBefore: string;
  readonly notAfter: string;
}

export interface TrustBundle {
  readonly format: string;
  readonly policyId: string;
  readonly rootKeyId: string;
  readonly rootVersion: number;
  readonly bundleVersion: number;
  readonly issuedAt: string;
  readonly expiresAt: string;
  readonly signers: ReadonlyArray<TrustedSigner>;
  readonly revokedKeyIds: ReadonlyArray<string>;
}

/** Verifier configuration. `trustedRootPublicKey` must come from an independent channel, never from a bundle or receipt. */
export interface SignerTrustConfig {
  readonly trustedRootPublicKey: Uint8Array;
  /** Optional second, independently recorded anchor: the expected root key ID. Must equal keyIdOf(trustedRootPublicKey). */
  readonly expectedRootKeyId?: string | undefined;
  /** Rollback policy: bundles with a lower bundle_version are rejected. */
  readonly minBundleVersion: number;
  /** Verification time, "YYYY-MM-DDTHH:MM:SSZ". */
  readonly now: string;
}

export interface TrustBundleResult {
  readonly ok: boolean;
  readonly code: SignerTrustCode;
  readonly detail: string;
  readonly bundle?: TrustBundle | undefined;
}

export interface SignerResolution extends TrustBundleResult {
  readonly signer?: TrustedSigner | undefined;
  /** A core TrustAnchorBundle that authorizes exactly this one signer; present only when ok. */
  readonly coreBundle?: TrustAnchorBundle | undefined;
  readonly coreKeyId?: KeyId | undefined;
}

export interface ReceiptTrustResult extends SignerResolution {
  readonly verification?: VerificationResult | undefined;
}

// ---------------------------------------------------------------------------
// Encodings
// ---------------------------------------------------------------------------

const HEX64 = /^[0-9a-f]{64}$/;
const UTC_SECONDS = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$/;
const UTC_ANY = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?Z$/;

function toHex(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

/** Key ID = lowercase hex SHA-256 of the raw 32-byte Ed25519 public key. */
export function keyIdOf(publicKey: Uint8Array): string {
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== 32) throw new TypeError("public key must be 32 raw bytes");
  return toHex(sha256(publicKey));
}

export function isKeyIdString(v: unknown): v is string {
  return typeof v === "string" && HEX64.test(v);
}

export function isUtcSeconds(v: unknown): v is string {
  if (typeof v !== "string") return false;
  const m = UTC_SECONDS.exec(v);
  if (m === null) return false;
  const mo = Number(m[2]); const d = Number(m[3]); const h = Number(m[4]); const mi = Number(m[5]); const s = Number(m[6]);
  return mo >= 1 && mo <= 12 && d >= 1 && d <= 31 && h <= 23 && mi <= 59 && s <= 59;
}

/** Second-resolution prefix of an RFC 3339 UTC timestamp, or null. A fraction is dropped (callers treat equality conservatively). */
function secondsPrefix(ts: string): string | null {
  const m = UTC_ANY.exec(ts);
  return m === null ? null : (m[1] as string);
}

function sec(ts: string): string {
  return ts.slice(0, 19);
}

function payloadMap(b: TrustBundle): Map<string, CborValue> {
  const m = new Map<string, CborValue>();
  m.set("format", b.format);
  m.set("policy_id", b.policyId);
  m.set("root_key_id", b.rootKeyId);
  m.set("root_version", b.rootVersion);
  m.set("bundle_version", b.bundleVersion);
  m.set("issued_at", b.issuedAt);
  m.set("expires_at", b.expiresAt);
  m.set("signers", b.signers.map((s) => {
    const e = new Map<string, CborValue>();
    e.set("key_id", s.keyId);
    e.set("public_key", s.publicKey);
    e.set("not_before", s.notBefore);
    e.set("not_after", s.notAfter);
    return e;
  }));
  m.set("revoked_key_ids", [...b.revokedKeyIds]);
  return m;
}

/** Canonical payload bytes of a trust bundle (deterministic CBOR). */
export function encodeTrustBundlePayload(b: TrustBundle): Uint8Array {
  return cborEncodeDeterministic(payloadMap(b));
}

function sigMessage(payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(SIG_DOMAIN.length + payload.length);
  out.set(SIG_DOMAIN, 0);
  out.set(payload, SIG_DOMAIN.length);
  return out;
}

/** Root signs a bundle. The root secret key is used only here. */
export function signTrustBundle(b: TrustBundle, rootSecretKey: Uint8Array): Uint8Array {
  const payload = encodeTrustBundlePayload(b);
  const signature = ed25519Sign(sigMessage(payload), rootSecretKey);
  return cborEncodeDeterministic([SIGNED_TRUST_BUNDLE_TAG, payload, signature]);
}

// ---------------------------------------------------------------------------
// Decoding (strict, closed schema)
// ---------------------------------------------------------------------------

const PAYLOAD_KEYS = ["format", "policy_id", "root_key_id", "root_version", "bundle_version", "issued_at", "expires_at", "signers", "revoked_key_ids"];
const SIGNER_KEYS = ["key_id", "public_key", "not_before", "not_after"];

class Malformed extends Error {
  readonly code: SignerTrustCode;
  constructor(code: SignerTrustCode, message: string) { super(message); this.code = code; }
}

function closedMap(v: CborValue, keys: ReadonlyArray<string>, ctx: string, optional: ReadonlyArray<string> = []): ReadonlyMap<unknown, CborValue> {
  if (!(v instanceof Map)) throw new Malformed("TRUST_BUNDLE_MALFORMED", `${ctx} is not a map`);
  for (const k of v.keys()) {
    if (typeof k !== "string" || !keys.includes(k)) throw new Malformed("TRUST_BUNDLE_MALFORMED", `${ctx} has unknown key`);
  }
  for (const k of keys) {
    if (!v.has(k) && !optional.includes(k)) throw new Malformed("TRUST_BUNDLE_MALFORMED", `${ctx} lacks ${k}`);
  }
  return v as ReadonlyMap<unknown, CborValue>;
}

function str(m: ReadonlyMap<unknown, CborValue>, k: string): string {
  const v = m.get(k);
  if (typeof v !== "string" || v.length === 0) throw new Malformed("TRUST_BUNDLE_MALFORMED", `${k} must be a non-empty string`);
  return v;
}

function uint(m: ReadonlyMap<unknown, CborValue>, k: string): number {
  const v = m.get(k);
  const n = typeof v === "bigint" ? Number(v) : v;
  if (typeof n !== "number" || !Number.isSafeInteger(n) || n < 0) throw new Malformed("TRUST_BUNDLE_MALFORMED", `${k} must be a non-negative integer`);
  return n;
}

function time(m: ReadonlyMap<unknown, CborValue>, k: string): string {
  const v = m.get(k);
  if (!isUtcSeconds(v)) throw new Malformed("TRUST_BUNDLE_MALFORMED", `${k} must be YYYY-MM-DDTHH:MM:SSZ`);
  return v;
}

/** Decode a payload. Throws Malformed. Revocation evidence is required (W1 fail-closed contract). */
function decodePayload(payload: Uint8Array): TrustBundle {
  let root: CborValue;
  try { root = cborDecode(payload); } catch { throw new Malformed("TRUST_BUNDLE_MALFORMED", "payload is not CBOR"); }
  if (root instanceof Map && !root.has("revoked_key_ids")) throw new Malformed("REVOCATION_EVIDENCE_MISSING", "revoked_key_ids is missing");
  const m = closedMap(root, PAYLOAD_KEYS, "bundle");
  const rawSigners = m.get("signers");
  if (!Array.isArray(rawSigners)) throw new Malformed("TRUST_BUNDLE_MALFORMED", "signers must be an array");
  const seen = new Set<string>();
  const signers: TrustedSigner[] = rawSigners.map((s, i) => {
    const e = closedMap(s, SIGNER_KEYS, `signers[${String(i)}]`);
    const keyId = e.get("key_id");
    const pk = e.get("public_key");
    if (!isKeyIdString(keyId)) throw new Malformed("TRUST_BUNDLE_MALFORMED", `signers[${String(i)}].key_id is not 64 lowercase hex`);
    if (!(pk instanceof Uint8Array) || pk.length !== 32) throw new Malformed("TRUST_BUNDLE_MALFORMED", `signers[${String(i)}].public_key is not 32 bytes`);
    if (keyIdOf(pk) !== keyId) throw new Malformed("SIGNER_KEY_ID_MISMATCH", `signers[${String(i)}].key_id does not equal SHA-256 of its public key`);
    if (seen.has(keyId)) throw new Malformed("TRUST_BUNDLE_MALFORMED", "duplicate signer key_id");
    seen.add(keyId);
    const notBefore = time(e, "not_before");
    const notAfter = time(e, "not_after");
    if (!(notBefore < notAfter)) throw new Malformed("TRUST_BUNDLE_MALFORMED", `signers[${String(i)}] validity window is empty`);
    return { keyId, publicKey: pk, notBefore, notAfter };
  });
  const rawRevoked = m.get("revoked_key_ids");
  if (!Array.isArray(rawRevoked) || !rawRevoked.every(isKeyIdString)) {
    throw new Malformed("REVOCATION_EVIDENCE_INVALID", "revoked_key_ids must be an array of 64-lowercase-hex key IDs");
  }
  const b: TrustBundle = {
    format: str(m, "format"), policyId: str(m, "policy_id"), rootKeyId: str(m, "root_key_id"),
    rootVersion: uint(m, "root_version"), bundleVersion: uint(m, "bundle_version"),
    issuedAt: time(m, "issued_at"), expiresAt: time(m, "expires_at"), signers, revokedKeyIds: rawRevoked as string[],
  };
  if (!isKeyIdString(b.rootKeyId)) throw new Malformed("TRUST_BUNDLE_MALFORMED", "root_key_id is not 64 lowercase hex");
  if (!(b.issuedAt < b.expiresAt)) throw new Malformed("TRUST_BUNDLE_MALFORMED", "bundle validity window is empty");
  return b;
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

function fail(code: SignerTrustCode, detail: string): TrustBundleResult {
  return { ok: false, code, detail };
}

function checkConfig(config: SignerTrustConfig): TrustBundleResult | null {
  if (typeof config !== "object" || config === null) return fail("CONFIG_INVALID", "configuration is absent");
  if (!(config.trustedRootPublicKey instanceof Uint8Array) || config.trustedRootPublicKey.length !== 32) {
    return fail("CONFIG_INVALID", "trustedRootPublicKey must be 32 raw bytes from an independent channel");
  }
  if (!Number.isSafeInteger(config.minBundleVersion) || config.minBundleVersion < 0) return fail("CONFIG_INVALID", "minBundleVersion must be a non-negative integer");
  if (!isUtcSeconds(config.now)) return fail("CONFIG_INVALID", "now must be YYYY-MM-DDTHH:MM:SSZ");
  if (config.expectedRootKeyId !== undefined) {
    if (!isKeyIdString(config.expectedRootKeyId)) return fail("CONFIG_INVALID", "expectedRootKeyId must be 64 lowercase hex");
    if (keyIdOf(config.trustedRootPublicKey) !== config.expectedRootKeyId) {
      return fail("ROOT_FINGERPRINT_MISMATCH", "configured root public key does not match the configured root fingerprint");
    }
  }
  return null;
}

/**
 * Verify a signed trust bundle against the independently configured root. The signature is checked over the
 * raw payload bytes before the payload is decoded; nothing in the bundle can replace the configured root.
 */
export function verifyTrustBundle(signed: Uint8Array | null | undefined, config: SignerTrustConfig): TrustBundleResult {
  const bad = checkConfig(config);
  if (bad !== null) return bad;
  if (signed === null || signed === undefined || !(signed instanceof Uint8Array) || signed.length === 0) {
    return fail("TRUST_BUNDLE_MISSING", "no trust bundle supplied");
  }
  let outer: CborValue;
  try { outer = cborDecode(signed); } catch { return fail("TRUST_BUNDLE_MALFORMED", "signed bundle is not CBOR"); }
  if (!Array.isArray(outer) || outer.length !== 3 || outer[0] !== SIGNED_TRUST_BUNDLE_TAG ||
    !(outer[1] instanceof Uint8Array) || !(outer[2] instanceof Uint8Array) || outer[2].length !== 64) {
    return fail("TRUST_BUNDLE_MALFORMED", "signed bundle is not [tag, payload, signature]");
  }
  const payload = outer[1];
  const signature = outer[2];
  // 1. Signature under the configured root, before any payload field is trusted.
  if (!ed25519Verify(sigMessage(payload), signature, config.trustedRootPublicKey)) {
    return fail("TRUST_BUNDLE_SIGNATURE_INVALID", "bundle signature does not check under the configured root key");
  }
  // 2. Decode the authenticated payload; it must be canonical.
  let b: TrustBundle;
  try {
    b = decodePayload(payload);
  } catch (e) {
    return e instanceof Malformed ? fail(e.code, e.message) : fail("TRUST_BUNDLE_MALFORMED", "payload could not be decoded");
  }
  const reenc = encodeTrustBundlePayload(b);
  if (reenc.length !== payload.length || !reenc.every((x, i) => x === payload[i])) {
    return fail("TRUST_BUNDLE_MALFORMED", "payload is not in canonical encoding");
  }
  // 3. Identity, policy, validity, rollback.
  if (b.format !== TRUST_BUNDLE_FORMAT) return fail("TRUST_BUNDLE_MALFORMED", "unknown bundle format");
  if (b.rootKeyId !== keyIdOf(config.trustedRootPublicKey)) return fail("TRUST_BUNDLE_ROOT_MISMATCH", "bundle names a different root key ID");
  if (b.policyId !== SIGNER_TRUST_POLICY_ID) return fail("TRUST_BUNDLE_POLICY_MISMATCH", `policy_id must be ${SIGNER_TRUST_POLICY_ID}`);
  if (config.now < b.issuedAt) return fail("TRUST_BUNDLE_NOT_YET_VALID", "bundle issued_at is after now");
  if (config.now >= b.expiresAt) return fail("TRUST_BUNDLE_EXPIRED", "bundle expires_at is not after now");
  if (b.bundleVersion < config.minBundleVersion) return fail("TRUST_BUNDLE_ROLLBACK", `bundle_version ${String(b.bundleVersion)} is below the configured minimum ${String(config.minBundleVersion)}`);
  return { ok: true, code: "ACCEPT", detail: "trust bundle accepted", bundle: b };
}

/**
 * Resolve one signer through an accepted bundle. Listing in `signers` is necessary but not sufficient: the signer must
 * also be unrevoked and inside its validity window at `config.now` and at `atTime` (the receipt time) when given.
 */
export function resolveSigner(signed: Uint8Array | null | undefined, config: SignerTrustConfig, signerKeyId: string, atTime?: string): SignerResolution {
  const vb = verifyTrustBundle(signed, config);
  if (!vb.ok || vb.bundle === undefined) return vb;
  const b = vb.bundle;
  if (!isKeyIdString(signerKeyId)) return { ...fail("UNKNOWN_SIGNER", "signer key ID is not 64 lowercase hex"), bundle: b };
  const signer = b.signers.find((s) => s.keyId === signerKeyId);
  if (signer === undefined) return { ...fail("UNKNOWN_SIGNER", "signer is not listed in the accepted bundle"), bundle: b };
  if (b.revokedKeyIds.includes(signerKeyId)) return { ...fail("SIGNER_REVOKED", "signer is revoked by the root"), bundle: b, signer };
  const times = [sec(config.now)];
  if (atTime !== undefined) {
    const p = secondsPrefix(atTime);
    if (p === null) return { ...fail("RECEIPT_MALFORMED", "receipt timestamp is not RFC 3339 UTC"), bundle: b, signer };
    times.push(p);
  }
  for (const t of times) {
    if (t < sec(signer.notBefore)) return { ...fail("SIGNER_NOT_YET_VALID", "signer validity has not started"), bundle: b, signer };
    if (t >= sec(signer.notAfter)) return { ...fail("SIGNER_EXPIRED", "signer validity has ended"), bundle: b, signer };
  }
  const coreKeyId: KeyId = { issuerId: signer.keyId, keyVersion: 0 };
  const kid = `${signer.keyId}:0`;
  const coreBundle: TrustAnchorBundle = {
    bundleVersion: b.bundleVersion,
    authorizedIssuers: [coreKeyId],
    publicKeysByKeyId: new Map([[kid, signer.publicKey]]),
    revokedKeyIds: new Set<string>(b.revokedKeyIds.map((r) => `${r}:0`)),
  };
  return { ok: true, code: "ACCEPT", detail: "signer authorized by the accepted bundle", bundle: b, signer, coreBundle, coreKeyId };
}

/**
 * Verify a core COSE_Sign1 receipt under the two-tier trust: bundle under the configured root, signer from the
 * bundle, then the full core verifier (authorization, revocation and replay behavior unchanged from W1).
 * The receipt's protected-header issuer_id must be the signer key ID and key_version must be 0.
 */
export function verifyReceiptUnderRoot(receipt: Uint8Array, signed: Uint8Array | null | undefined, config: SignerTrustConfig, context?: VerificationContext): ReceiptTrustResult {
  let issuerId: string;
  let keyVersion: number;
  let timestamp: string;
  let receiptBundleVersion: number;
  try {
    const env = parseEnvelope(receipt);
    const h = parseProtectedHeaders(env.protectedHeaders);
    issuerId = h.issuerId; keyVersion = h.keyVersion; timestamp = h.timestamp; receiptBundleVersion = h.bundleVersion;
  } catch {
    const vb = verifyTrustBundle(signed, config);
    return vb.ok ? { ...fail("RECEIPT_MALFORMED", "receipt does not parse"), bundle: vb.bundle } : vb;
  }
  if (keyVersion !== 0) return fail("RECEIPT_MALFORMED", "receipt key_version must be 0 under this policy");
  const r = resolveSigner(signed, config, issuerId, timestamp);
  if (!r.ok || r.coreBundle === undefined || r.coreKeyId === undefined) return r;
  // Core binds a receipt to the bundle version it was issued under (verifier.ts authorization axis). Reported explicitly.
  if (receiptBundleVersion !== r.coreBundle.bundleVersion) {
    return { ...r, ok: false, code: "RECEIPT_BUNDLE_VERSION_MISMATCH", detail: `receipt bundle_version ${String(receiptBundleVersion)} differs from the presented trust bundle version ${String(r.coreBundle.bundleVersion)}` };
  }
  const verification = verifyAttestation(receipt, r.coreKeyId, r.coreBundle, context);
  if (!verification.composite) return { ...r, ok: false, code: "RECEIPT_VERIFICATION_FAILED", detail: "core verification failed", verification };
  return { ...r, verification };
}
