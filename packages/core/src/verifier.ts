// SPDX-License-Identifier: Apache-2.0
// Verifier runtime hardened for replay-stable seven-axis execution.
//
// Hardening:
// - All seven axes ALWAYS evaluate; no short-circuiting between axes.
// - Axis evaluation order is fixed:
//     cryptographic → semantic → authorization → temporal → revocation → replay → chain
// - Per-axis errors are emitted in that same canonical order; within an
//   axis, the in-axis evaluator emits its errors in a stable deterministic
//   sequence.
// - No runtime clocks, no randomness, no mutable transcript state.
//
// Axis scope:
// - cryptographic axis: signature verify (Ed25519, or ECDSA P-256 for ES256/ESP256) against the reconstructed Sig_structure
// - semantic axis: COSE_Sign1 + protected-header structural validation
// - authorization axis: deterministic local lookup against TrustAnchorBundle
// - temporal axis: timestamp/counter validation against optional VerificationContext
// - revocation axis: deterministic local lookup against TrustAnchorBundle
// - replay axis: nonce/counter check via the replay tracker (pre-gated on cryptographic + semantic)
// - chain axis: prev_hash linkage of the decision stream (pre-gated on cryptographic + semantic)

import {
  buildSigStructure,
  CoseSign1ParseError,
  EDDSA_ALG,
  ES256_ALG,
  ESP256_ALG,
  isEcdsaP256Alg,
  isMlDsaAlg,
  ML_DSA_SIZES,
  parseCoseSign1,
  parseProtectedHeaders,
  SINGLE_SIGNER_RECEIPT_ALGS,
} from "./cose.ts";
import type { ProtectedHeaders } from "./cose.ts";
import { p256Verify } from "./p256.ts";
import { ed25519Verify } from "./primitives.ts";
import { serializeKeyId } from "./types.ts";
import { lookupRevocation } from "./revocation-evidence.ts";
import { copyBytesOnce, readKeyIdOnce, snapshotTrustAnchorBundle, snapshotVerificationContext } from "./identity-binding.ts";
import type {
  AttestationEnvelope,
  AxisError,
  AxisVerdicts,
  ChainVerificationMode,
  KeyId,
  MlDsaVerifier,
  ReplayVerificationMode,
  TrustAnchorBundle,
  VerificationContext,
  MlDsaVerificationContext,
  VerificationResult,
} from "./types.ts";

// Axis evaluation order is fixed and never short-circuited. Replay is the
// sixth axis; chain is the seventh.
const AXIS_KEYS = [
  "cryptographic",
  "semantic",
  "authorization",
  "temporal",
  "revocation",
  "replay",
  "chain",
] as const satisfies ReadonlyArray<keyof AxisVerdicts>;

// Pre-replay axes — the ones that must pass before the tracker may be called.
const PRE_REPLAY_GATES: ReadonlyArray<"cryptographic" | "semantic"> = [
  "cryptographic",
  "semantic",
];

// Pre-chain axes — the chain axis observes the same crypto+semantic pre-gates
// as the replay axis. A receipt whose headers cannot be parsed cannot be
// chain-checked; a receipt whose signature is invalid is not a real artifact
// to chain.
const PRE_CHAIN_GATES: ReadonlyArray<"cryptographic" | "semantic"> = [
  "cryptographic",
  "semantic",
];

type ReplayAxisValue = boolean | "not_evaluated";
type ChainAxisValue = boolean | "not_evaluated";

interface AxisAccumulator {
  cryptographic: boolean;
  semantic: boolean;
  authorization: boolean;
  temporal: boolean;
  revocation: boolean;
  replay: ReplayAxisValue;
  chain: ChainAxisValue;
}

function emptyPass(): AxisAccumulator {
  return {
    cryptographic: true,
    semantic: true,
    authorization: true,
    temporal: true,
    revocation: true,
    replay: true,
    chain: true,
  };
}

function emitError(
  errors: Array<AxisError>,
  axis: keyof AxisVerdicts,
  code: string,
  message: string,
): void {
  errors.push({ axis, code, message });
}

function axisPasses(value: boolean | "not_evaluated"): boolean {
  // "not_evaluated" is treated as non-failing for composite purposes
  // (legacy/inspect modes do not flip composite to false on the replay axis).
  return value === true || value === "not_evaluated";
}

function buildResult(acc: AxisAccumulator, errors: ReadonlyArray<AxisError>): VerificationResult {
  const axes: AxisVerdicts = {
    cryptographic: acc.cryptographic,
    semantic: acc.semantic,
    authorization: acc.authorization,
    temporal: acc.temporal,
    revocation: acc.revocation,
    replay: acc.replay,
    chain: acc.chain,
  };
  const composite =
    axes.cryptographic &&
    axes.semantic &&
    axes.authorization &&
    axes.temporal &&
    axes.revocation &&
    axisPasses(axes.replay) &&
    axisPasses(axes.chain);
  return { axes, composite, perAxisErrors: errors };
}

/**
 * Parse a COSE_Sign1 attestation envelope from canonical CBOR bytes.
 *
 * Thin alias for `parseCoseSign1` exposed at the verifier boundary so callers
 * can reach the parsed envelope without importing the COSE primitives layer.
 * Throws `CoseSign1ParseError` on malformed input; the in-axis evaluator
 * wrappers used by `verifyAttestation` catch that path and emit
 * `ENVELOPE_PARSE_FAILED` rather than re-throwing.
 *
 * @example
 * const env = parseEnvelope(receiptBytes);
 * // env.protectedHeaders, env.payload, env.signature
 */
export function parseEnvelope(attestationBytes: Uint8Array): AttestationEnvelope {
  return parseCoseSign1(attestationBytes);
}

/**
 * Evaluate the cryptographic axis of a parsed envelope against a public key.
 *
 * Reconstructs the canonical Sig_structure from the envelope's protected
 * headers and payload and returns `true` iff the signature verifies under the
 * algorithm named in those headers (`ed25519Verify`, or `p256Verify` for
 * ES256 / ESP256).
 *
 * Returns `false` (not an error) when the signature does not verify. Does
 * not consult the trust-anchor bundle or the verification context — it is
 * the pure cryptographic verdict only.
 *
 * @example
 * const env = parseEnvelope(receiptBytes);
 * const ok = evaluateCryptographicAxis(env, publicKey);
 */
export function evaluateCryptographicAxis(
  envelope: AttestationEnvelope,
  publicKey: Uint8Array,
  mlDsaVerifier?: MlDsaVerifier,
): boolean {
  const sigStructure = buildSigStructure(envelope.protectedHeaders, envelope.payload);
  // The algorithm is read from the protected header that the signature covers. A header that does not
  // parse falls through to the EdDSA check (the earlier behaviour); the semantic axis fails it anyway.
  // The key form must match the algorithm: a 32-byte key never verifies an ES256 receipt and a
  // 65-byte point never verifies an EdDSA receipt (ed25519Verify and p256Verify check the length).
  // ML-DSA: the key and signature must have the sizes of the parameter set the header names, and the
  // caller-supplied verifier must accept; without a verifier the axis fails (fail closed).
  const alg = receiptAlg(envelope);
  if (alg !== null && isMlDsaAlg(alg)) {
    const size = ML_DSA_SIZES.get(alg)!;
    if (mlDsaVerifier === undefined) return false;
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

function receiptAlg(envelope: AttestationEnvelope): number | null {
  try {
    return parseProtectedHeaders(envelope.protectedHeaders).alg;
  } catch {
    return null;
  }
}

function algName(alg: number | null): string {
  if (alg === ES256_ALG) return "ES256";
  if (alg === ESP256_ALG) return "ESP256";
  if (alg !== null && isMlDsaAlg(alg)) return ML_DSA_SIZES.get(alg)!.name;
  return "Ed25519";
}

/**
 * Evaluate the semantic axis of a parsed envelope.
 *
 * Validates the protected-header map under the substrate's closed schema:
 * `alg` is a supported identifier (EdDSA, ES256 or ESP256), `nonce` is 16 bytes, `issuerId` is non-empty,
 * `keyVersion` and `bundleVersion` are non-negative. Returns `false` on any
 * structural failure or when `parseProtectedHeaders` throws.
 *
 * @example
 * const ok = evaluateSemanticAxis(parseEnvelope(receiptBytes));
 */
export function evaluateSemanticAxis(envelope: AttestationEnvelope): boolean {
  try {
    const headers = parseProtectedHeaders(envelope.protectedHeaders);
    if (!SINGLE_SIGNER_RECEIPT_ALGS.includes(headers.alg)) return false;
    if (headers.nonce.length !== 16) return false;
    if (headers.issuerId.length === 0) return false;
    if (headers.keyVersion < 0) return false;
    if (headers.bundleVersion < 0) return false;
    return true;
  } catch {
    return false;
  }
}

/**
 * Evaluate the authorization axis of a parsed envelope against a trust-anchor
 * bundle.
 *
 * The signer's `(issuerId, keyVersion)` must appear in `bundle.authorizedIssuers`
 * or `bundle.publicKeysByKeyId`, and the envelope's `bundleVersion` header must
 * match `bundle.bundleVersion`. Returns `false` (not an error) on mismatch or
 * when the protected headers fail to parse.
 *
 * The authorization decision is a deterministic local lookup against the
 * caller-supplied bundle; no network or registry calls.
 *
 * @example
 * const ok = evaluateAuthorizationAxis(parseEnvelope(receiptBytes), bundle);
 */
export function evaluateAuthorizationAxis(
  envelope: AttestationEnvelope,
  bundle: TrustAnchorBundle,
): boolean {
  try {
    const headers = parseProtectedHeaders(envelope.protectedHeaders);
    if (headers.bundleVersion !== bundle.bundleVersion) return false;
    const keyId: KeyId = { issuerId: headers.issuerId, keyVersion: headers.keyVersion };
    const keyIdStr = serializeKeyId(keyId);
    // R3: authorization requires the issuer to be LISTED in authorizedIssuers.
    // A public key present in publicKeysByKeyId is key material for the cryptographic axis only;
    // it never authorizes by itself (KEY-ROTATION-AND-REVOCATION.md: removal from the authorized
    // list must deny even if the key is still in the bundle).
    void keyIdStr;
    return bundle.authorizedIssuers.some(
      (k) => k.issuerId === keyId.issuerId && k.keyVersion === keyId.keyVersion,
    );
  } catch {
    return false;
  }
}

const RFC3339_UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/;

/**
 * Evaluate the temporal axis of a parsed envelope.
 *
 * Validates the envelope's `timestamp` is RFC3339 UTC with `Z` suffix and
 * parses to a finite epoch, and that `counter` is non-negative. When
 * `context` is supplied, additionally enforces monotonicity against
 * `lastSeenCounterByKeyId` and `lastSeenTimestampByKeyId` for the signer's
 * key id. Returns `false` (not an error) on any failure.
 *
 * No host clock is consulted; the verdict is a pure function of envelope
 * fields and caller-supplied context.
 *
 * @example
 * const env = parseEnvelope(receiptBytes);
 * const ok = evaluateTemporalAxis(env);
 * const okMono = evaluateTemporalAxis(env, {
 *   lastSeenCounterByKeyId: new Map([["issuer-a:0", 41n]]),
 * });
 */
export function evaluateTemporalAxis(
  envelope: AttestationEnvelope,
  context?: VerificationContext,
): boolean {
  try {
    const headers = parseProtectedHeaders(envelope.protectedHeaders);
    if (!RFC3339_UTC_RE.test(headers.timestamp)) return false;
    const parsedTs = Date.parse(headers.timestamp);
    if (Number.isNaN(parsedTs)) return false;
    if (headers.counter < 0n) return false;

    if (context !== undefined) {
      const keyIdStr = serializeKeyId({
        issuerId: headers.issuerId,
        keyVersion: headers.keyVersion,
      });
      const lastSeenCounter = context.lastSeenCounterByKeyId?.get(keyIdStr);
      if (lastSeenCounter !== undefined && headers.counter <= lastSeenCounter) {
        return false;
      }
      const lastSeenTimestamp = context.lastSeenTimestampByKeyId?.get(keyIdStr);
      if (lastSeenTimestamp !== undefined) {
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

/**
 * Evaluate the revocation axis of a parsed envelope against a trust-anchor
 * bundle.
 *
 * Returns `true` when the signer's key id is not present in
 * `bundle.revokedKeyIds`. Returns `false` on a revocation hit, when the protected
 * headers fail to parse, or when NO revocation set is supplied (missing revocation
 * evidence cannot confirm the axis; an explicit empty set is valid evidence).
 *
 * The revocation decision is a deterministic local lookup; no network
 * calls. Revocation lists are caller-supplied via the bundle.
 *
 * @example
 * const ok = evaluateRevocationAxis(parseEnvelope(receiptBytes), bundle);
 */
export function evaluateRevocationAxis(
  envelope: AttestationEnvelope,
  bundle: TrustAnchorBundle,
): boolean {
  try {
    const headers = parseProtectedHeaders(envelope.protectedHeaders);
    // R3: missing revocation evidence cannot confirm the axis (fail closed). An explicit empty
    // set is valid evidence meaning "nothing revoked".
    const keyIdStr = serializeKeyId({
      issuerId: headers.issuerId,
      keyVersion: headers.keyVersion,
    });
    // W1-REVOKE-NEG: missing, invalid (wrong shape, a has() that throws) or a hit all fail closed.
    return lookupRevocation(bundle.revokedKeyIds, [keyIdStr]) === "CLEAR";
  } catch {
    return false;
  }
}

/**
 * Compose a seven-axis verdict bundle into a `VerificationResult`.
 *
 * `composite` is the AND of every axis verdict, with `"not_evaluated"` on
 * the replay or chain axes treated as non-failing. The supplied
 * `AxisVerdicts` is preserved verbatim under `result.axes`; `perAxisErrors`
 * is initialized empty.
 *
 * The composite collapse rule here matches the one applied internally by
 * `verifyAttestation` when it builds its result; `composeVerdict` is the
 * publicly-reachable helper for callers that compute axes independently.
 *
 * @example
 * const result = composeVerdict({
 *   cryptographic: true,
 *   semantic: true,
 *   authorization: true,
 *   temporal: true,
 *   revocation: true,
 *   replay: "not_evaluated",
 *   chain: "not_evaluated",
 * });
 * // result.composite === true
 */
export function composeVerdict(axes: AxisVerdicts): VerificationResult {
  // Replay and chain axes are `boolean | "not_evaluated"`; `"not_evaluated"` is
  // treated as non-failing for composite purposes. All other axes are boolean.
  const composite =
    axes.cryptographic &&
    axes.semantic &&
    axes.authorization &&
    axes.temporal &&
    axes.revocation &&
    (axes.replay === true || axes.replay === "not_evaluated") &&
    (axes.chain === true || axes.chain === "not_evaluated");
  return { axes, composite, perAxisErrors: [] };
}

// -- Hardened per-axis evaluators ---------------------------------------------
//
// Each per-axis evaluator below ALWAYS executes regardless of other axes'
// outcomes. They append AxisErrors in a stable deterministic in-axis sequence.

function evalCryptographicAxis(
  envelope: AttestationEnvelope,
  signerKeyId: KeyId,
  bundle: TrustAnchorBundle,
  errors: Array<AxisError>,
  mlDsaVerifier?: MlDsaVerifier,
): boolean {
  const signerKeyStr = serializeKeyId(signerKeyId);
  const publicKey =
    bundle.publicKeysByKeyId === undefined ? undefined : bundle.publicKeysByKeyId.get(signerKeyStr);
  if (publicKey === undefined) {
    emitError(
      errors,
      "cryptographic",
      "PUBLIC_KEY_NOT_RESOLVED",
      `no public key bound for ${signerKeyStr} in trust anchor bundle`,
    );
    return false;
  }
  const alg = receiptAlg(envelope);
  if (alg !== null && isMlDsaAlg(alg) && mlDsaVerifier === undefined) {
    emitError(
      errors,
      "cryptographic",
      "ML_DSA_VERIFIER_NOT_SUPPLIED",
      `${algName(alg)} receipt but no mlDsaVerifier in VerificationContext; this package holds no ML-DSA implementation`,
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

function evalSemanticAxis(
  envelope: AttestationEnvelope,
  signerKeyId: KeyId,
  errors: Array<AxisError>,
): boolean {
  let headers: ProtectedHeaders | null = null;
  try {
    headers = parseProtectedHeaders(envelope.protectedHeaders);
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    emitError(errors, "semantic", "PROTECTED_HEADERS_PARSE_FAILED", reason);
    return false;
  }
  let ok = true;
  if (!SINGLE_SIGNER_RECEIPT_ALGS.includes(headers.alg)) {
    emitError(
      errors,
      "semantic",
      "PROTECTED_HEADERS_INVALID",
      `alg=${String(headers.alg)} not EdDSA (-8), ES256 (-7), ESP256 (-9) or ML-DSA-44/65/87 (-48/-49/-50)`,
    );
    ok = false;
  }
  if (headers.nonce.length !== 16) {
    emitError(
      errors,
      "semantic",
      "PROTECTED_HEADERS_INVALID",
      `nonce length ${String(headers.nonce.length)} ≠ 16`,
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
  if (
    headers.issuerId !== signerKeyId.issuerId ||
    headers.keyVersion !== signerKeyId.keyVersion
  ) {
    emitError(
      errors,
      "semantic",
      "KEY_ID_MISMATCH",
      `protected headers (${headers.issuerId}, ${String(headers.keyVersion)}) differ from signerKeyId (${signerKeyId.issuerId}, ${String(signerKeyId.keyVersion)})`,
    );
    ok = false;
  }
  return ok;
}

function evalAuthorizationAxis(
  envelope: AttestationEnvelope,
  bundle: TrustAnchorBundle,
  errors: Array<AxisError>,
): boolean {
  const ok = evaluateAuthorizationAxis(envelope, bundle);
  if (!ok) {
    emitError(
      errors,
      "authorization",
      "ISSUER_NOT_AUTHORIZED",
      "(issuer_id, key_version) not in trust anchor bundle or bundle_version mismatch",
    );
    return false;
  }
  return true;
}

function evalTemporalAxis(
  envelope: AttestationEnvelope,
  context: VerificationContext | undefined,
  errors: Array<AxisError>,
): boolean {
  const ok = evaluateTemporalAxis(envelope, context);
  if (!ok) {
    emitError(
      errors,
      "temporal",
      "TEMPORAL_AXIS_FAILED",
      "timestamp/counter validation failed (format error, regression, or replay)",
    );
    return false;
  }
  return true;
}

/** True when the lookup of this envelope's key id in the revocation set fails (INVALID), as opposed to a hit or a header parse failure. */
function revocationLookupFails(envelope: AttestationEnvelope, bundle: TrustAnchorBundle): boolean {
  let keyIdStr: string;
  try {
    const headers = parseProtectedHeaders(envelope.protectedHeaders);
    keyIdStr = serializeKeyId({ issuerId: headers.issuerId, keyVersion: headers.keyVersion });
  } catch {
    return false;
  }
  return lookupRevocation(bundle.revokedKeyIds, [keyIdStr]) === "INVALID";
}

function evalRevocationAxis(
  envelope: AttestationEnvelope,
  bundle: TrustAnchorBundle,
  errors: Array<AxisError>,
): boolean {
  const ok = evaluateRevocationAxis(envelope, bundle);
  if (!ok) {
    if (bundle.revokedKeyIds === undefined) {
      emitError(
        errors,
        "revocation",
        "REVOCATION_EVIDENCE_MISSING",
        "trust anchor bundle carries no revocation set; missing revocation evidence cannot confirm the axis",
      );
      return false;
    }
    // W1-REVOKE-NEG: invalid revocation data is its own failure, never reported as a revoked key. The key id passed here only
    // probes the set's shape and lookup; a parse failure of the headers already failed the axis above as before.
    if (lookupRevocation(bundle.revokedKeyIds, []) === "INVALID" || revocationLookupFails(envelope, bundle)) {
      emitError(
        errors,
        "revocation",
        "REVOCATION_EVIDENCE_INVALID",
        "trust anchor bundle's revocation set is not a usable set (wrong shape, or its lookup failed); invalid revocation evidence cannot confirm the axis",
      );
      return false;
    }
    emitError(
      errors,
      "revocation",
      "KEY_REVOKED",
      "(issuer_id, key_version) present in trust anchor revocation set",
    );
    return false;
  }
  return true;
}

function defaultReplayMode(context: VerificationContext | undefined): ReplayVerificationMode {
  // R-8 verifier half (Owner ruling A1, 5 Dec 2026): a replayMode the verifier does not recognise (a mis-cased or padded "strict",
  // a number) fails CLOSED as "strict" instead of falling through to the non-strict not_evaluated path. An absent replayMode
  // keeps the documented default "legacy": whether that default changes is the Owner's pending architectural ruling.
  const m: unknown = context?.replayMode;
  if (m === undefined || m === null) return "legacy";
  return m === "strict" || m === "inspect" || m === "legacy" ? m : "strict";
}

/**
 * Evaluate the replay axis.
 *
 * MUST be called only after `cryptographic` AND `semantic` axes have evaluated.
 * Caller passes their pass/fail outcomes; if either failed, this evaluator
 * returns `"not_evaluated"` WITHOUT calling the tracker — receipts that fail
 * the prior axes do NOT consume nonce/counter state (protects the tracker
 * against poisoning by invalid receipts).
 */
function evalReplayAxis(
  envelope: AttestationEnvelope,
  preReplayPasses: {
    cryptographic: boolean;
    semantic: boolean;
    authorization?: boolean;
    temporal?: boolean;
    revocation?: boolean;
  },
  context: VerificationContext | undefined,
  errors: Array<AxisError>,
): ReplayAxisValue {
  const mode = defaultReplayMode(context);

  // Mutation-order discipline: the tracker is NEVER called when crypto or
  // semantic failed. The receipt cannot consume nonce/counter state.
  if (!preReplayPasses.cryptographic || !preReplayPasses.semantic) {
    return "not_evaluated";
  }
  // R repair B.5: by default a validly signed receipt that fails a verifier-local
  // axis (authorization, temporal, revocation) must not consume tracker state
  // either. Callers that need the earlier behavior pass
  // replayConsumption: "after-signature-and-schema".
  if (
    (context?.replayConsumption ?? "after-all-local-axes") === "after-all-local-axes" &&
    (preReplayPasses.authorization === false ||
      preReplayPasses.temporal === false ||
      preReplayPasses.revocation === false)
  ) {
    return "not_evaluated";
  }

  // Re-parse headers (cheap; safe because semantic passed).
  let headers: ReturnType<typeof parseProtectedHeaders>;
  try {
    headers = parseProtectedHeaders(envelope.protectedHeaders);
  } catch (err) {
    // Should not happen if semantic passed, but emit defensively.
    const reason = err instanceof Error ? err.message : String(err);
    emitError(errors, "replay", "PROTECTED_HEADERS_PARSE_FAILED", reason);
    return false;
  }

  // Legacy receipt path — no stream_id present.
  if (headers.streamId === undefined) {
    // All three modes report LEGACY_STREAM_ID_MISSING for legacy receipts.
    // - strict: replay axis FAILS (composite false)
    // - inspect / legacy: replay axis NOT_EVALUATED (composite unaffected)
    if (mode === "strict") {
      emitError(
        errors,
        "replay",
        "LEGACY_STREAM_ID_MISSING",
        "receipt has no stream_id; legacy receipts cannot be replay-tracked under strict mode",
      );
      return false;
    }
    emitError(
      errors,
      "replay",
      "LEGACY_STREAM_ID_MISSING",
      "receipt has no stream_id; replay axis not evaluated (legacy / inspect mode)",
    );
    return "not_evaluated";
  }

  // Replay-eligible receipt path — stream_id present. Tracker required.
  if (context?.replayTracker === undefined) {
    if (mode === "strict") {
      emitError(
        errors,
        "replay",
        "REPLAY_TRACKER_UNAVAILABLE",
        "no replay tracker supplied in VerificationContext under strict mode",
      );
      return false;
    }
    // R-8 verifier half (S8-28; Owner ruling A1, 5 Dec 2026): an EXPLICIT replayMode "legacy" is for receipts without stream_id.
    // It may not wave through a receipt that carries one without replay evidence. Same code, no new public code.
    if (context?.replayMode === "legacy") {
      emitError(
        errors,
        "replay",
        "REPLAY_TRACKER_UNAVAILABLE",
        "explicit replayMode legacy cannot accept a receipt that carries stream_id without a replay tracker (S8-28)",
      );
      return false;
    }
    // inspect / legacy: not_evaluated without flipping composite.
    emitError(
      errors,
      "replay",
      "REPLAY_TRACKER_UNAVAILABLE",
      "no replay tracker supplied in VerificationContext; replay axis not evaluated",
    );
    return "not_evaluated";
  }

  const scope = {
    issuerKeyId: { issuerId: headers.issuerId, keyVersion: headers.keyVersion },
    streamId: headers.streamId,
  } as const;

  // R3: a tracker that throws (I/O failure, lock error, fencing abort) is a clean replay-axis FAILURE, never an
  // exception out of verification and never an accept.
  let verdict: ReturnType<typeof context.replayTracker.recordReplayAttempt>;
  try {
    verdict = context.replayTracker.recordReplayAttempt(scope, headers.nonce, headers.counter);
  } catch (err) {
    emitError(
      errors,
      "replay",
      "REPLAY_TRACKER_UNAVAILABLE",
      `replay tracker failed: ${err instanceof Error ? err.message : String(err)}`,
    );
    return false;
  }
  if (verdict.accepted) {
    return true;
  }
  emitError(errors, "replay", verdict.reason, replayMessage(verdict.reason));
  return false;
}

function replayMessage(code: string): string {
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

function defaultChainMode(context: VerificationContext | undefined): ChainVerificationMode {
  return context?.chainMode ?? "legacy";
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

/**
 * Evaluate the chain axis.
 *
 * MUST be called only after `cryptographic` AND `semantic` axes have evaluated.
 * If either failed, returns `"not_evaluated"` without inspecting the receipt's
 * `prev_hash` (protected headers cannot be trusted when semantic failed; an
 * invalid signature is not a real chain link).
 *
 * Mode behavior:
 *   - `legacy` (default): returns `"not_evaluated"`; no error emitted. Preserves
 *     pre-chain-axis caller behavior.
 *   - `sequence`: returns `"not_evaluated"`; sequence verifier owns the chain
 *     verdict for receipts within a sequence (see `verifyAttestationSequence`).
 *   - `genesis`: receipt must be genesis-shaped (prev_hash absent or null).
 *     Concrete bytes → ORPHAN_RECEIPT.
 *   - `strict`: caller-supplied `trustedPrevChainHeadHash` determines verdict.
 *     Strict matrix (matching across all four combinations of trusted/receipt
 *     genesis-shape) is enforced inline below.
 */
function evalChainAxis(
  envelope: AttestationEnvelope,
  preChainPasses: { cryptographic: boolean; semantic: boolean },
  context: VerificationContext | undefined,
  errors: Array<AxisError>,
): ChainAxisValue {
  const mode = defaultChainMode(context);

  // Pre-gate: chain axis does NOT evaluate when crypto or semantic failed.
  if (!preChainPasses.cryptographic || !preChainPasses.semantic) {
    return "not_evaluated";
  }

  // Modes that do not evaluate at the single-receipt verifier layer.
  if (mode === "legacy" || mode === "sequence") {
    return "not_evaluated";
  }

  // Re-parse headers (cheap; safe because semantic passed).
  let headers: ProtectedHeaders;
  try {
    headers = parseProtectedHeaders(envelope.protectedHeaders);
  } catch (err) {
    // Should not happen if semantic passed, but emit defensively.
    const reason = err instanceof Error ? err.message : String(err);
    emitError(errors, "chain", "PROTECTED_HEADERS_PARSE_FAILED", reason);
    return false;
  }

  const receiptIsGenesisShaped =
    headers.prevHash === undefined || headers.prevHash === null;

  if (mode === "genesis") {
    if (receiptIsGenesisShaped) {
      return true;
    }
    emitError(
      errors,
      "chain",
      "ORPHAN_RECEIPT",
      "receipt carries a concrete prev_hash but no predecessor context (genesis mode)",
    );
    return false;
  }

  // mode === "strict"
  const trusted = context?.trustedPrevChainHeadHash;
  const trustedIsGenesisShaped = trusted === undefined || trusted === null;

  if (trustedIsGenesisShaped && receiptIsGenesisShaped) {
    return true;
  }
  if (trustedIsGenesisShaped && !receiptIsGenesisShaped) {
    emitError(
      errors,
      "chain",
      "ORPHAN_RECEIPT",
      "receipt carries a concrete prev_hash but caller supplied no trustedPrevChainHeadHash",
    );
    return false;
  }
  if (!trustedIsGenesisShaped && receiptIsGenesisShaped) {
    emitError(
      errors,
      "chain",
      "CHAIN_BROKEN",
      "caller supplied a trustedPrevChainHeadHash but receipt is genesis-shaped (no prev_hash)",
    );
    return false;
  }
  // Both non-genesis. Compare bytes.
  if (!bytesEqual(trusted as Uint8Array, headers.prevHash as Uint8Array)) {
    emitError(
      errors,
      "chain",
      "PREV_HASH_MISMATCH",
      "receipt prev_hash does not match caller-supplied trustedPrevChainHeadHash",
    );
    return false;
  }
  return true;
}

/**
 * Canonical verifier.
 *
 * All seven axes ALWAYS evaluate; no axis short-circuits another. Axis order
 * is fixed: cryptographic → semantic → authorization → temporal → revocation
 * → replay → chain. Per-axis errors are emitted in that order, with stable
 * in-axis sub-ordering.
 *
 * Replay axis mutates tracker state ONLY after cryptographic AND semantic axes
 * pass. Receipts failing those gates do NOT consume nonce/counter state. Mode-
 * dependent behavior for legacy receipts / missing tracker is documented inline
 * in `evalReplayAxis` above.
 *
 * Chain axis observes the same crypto+semantic pre-gates. A receipt with
 * unparseable headers or invalid signature cannot be a chain link. Chain axis
 * is purely observational (no mutable state); the seventh axis does not
 * interact with the replay tracker.
 *
 * This is the canonical verification path. Issuer-side and external-verifier-
 * side execution is IDENTICAL via this function. No issuer-only shortcuts exist.
 *
 * No negotiation. Parameter mismatch against the trust anchor bundle fails
 * cryptographic or semantic.
 */
export function verifyAttestation(
  attestationBytes: Uint8Array,
  signerKeyId: KeyId,
  trustAnchorBundle: TrustAnchorBundle,
  context?: VerificationContext,
): VerificationResult {
  // GREEN-12 Item 3 (C11-c): every input is read ONCE, here, into independently owned copies, and only the copies are used below:
  // the attestation bytes (new bytes), the signer key id, the trust-anchor bundle (key map, revocation set and issuer records
  // copied below the top level) and the verification context (counter / timestamp maps copied). A getter, a Proxy or a write into
  // a caller's object while verification runs cannot give one axis a different value from another. A plain input gives results
  // identical to before.
  attestationBytes = copyBytesOnce(attestationBytes);
  signerKeyId = readKeyIdOnce(signerKeyId);
  trustAnchorBundle = snapshotTrustAnchorBundle(trustAnchorBundle);
  context = snapshotVerificationContext(context);
  const acc = emptyPass();
  const errors: Array<AxisError> = [];

  let envelope: AttestationEnvelope | null = null;
  let parseReason: string | null = null;
  try {
    envelope = parseCoseSign1(attestationBytes, { tagPolicy: context?.coseTagPolicy ?? "untagged-only" });
  } catch (err) {
    parseReason =
      err instanceof CoseSign1ParseError ? err.message : err instanceof Error ? err.message : String(err);
  }

  if (envelope === null) {
    // Every axis depends on the parsed envelope; emit ENVELOPE_PARSE_FAILED
    // on each in canonical axis order. All seven axes report a verdict
    // (false) — boolean-collapse forbidden. Replay and chain are forced to
    // false (NOT "not_evaluated") because the envelope is unparseable; no
    // mode override applies.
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

  // Strict axis order — each call ALWAYS executes, regardless of prior axes.
  acc.cryptographic = evalCryptographicAxis(envelope, signerKeyId, trustAnchorBundle, errors, (context as MlDsaVerificationContext | undefined)?.mlDsaVerifier);
  acc.semantic = evalSemanticAxis(envelope, signerKeyId, errors);
  acc.authorization = evalAuthorizationAxis(envelope, trustAnchorBundle, errors);
  acc.temporal = evalTemporalAxis(envelope, context, errors);
  acc.revocation = evalRevocationAxis(envelope, trustAnchorBundle, errors);
  // Replay axis MUST observe crypto+semantic pre-gates to avoid tracker
  // poisoning by invalid receipts. R repair B.5 (Owner decision: authorization
  // failure does not consume replay state): by default authorization, temporal
  // and revocation are ALSO pre-gates (see evalReplayAxis); the tracker is not
  // called when any of them failed. Callers that need the earlier behaviour pass
  // replayConsumption: "after-signature-and-schema".
  acc.replay = evalReplayAxis(
    envelope,
    {
      cryptographic: acc.cryptographic,
      semantic: acc.semantic,
      authorization: acc.authorization,
      temporal: acc.temporal,
      revocation: acc.revocation,
    },
    context,
    errors,
  );
  // Chain axis observes the same crypto+semantic pre-gates. It is purely
  // observational against caller-supplied trustedPrevChainHeadHash (strict
  // mode) or the receipt's own prev_hash field shape (genesis mode); legacy
  // and sequence modes return "not_evaluated".
  acc.chain = evalChainAxis(
    envelope,
    { cryptographic: acc.cryptographic, semantic: acc.semantic },
    context,
    errors,
  );

  return buildResult(acc, errors);
}

/**
 * The set of pre-axes that the replay axis observes before consulting the
 * replay tracker. Exposed for downstream verifiers and documentation;
 * matches the substrate's locked design — only `cryptographic` and
 * `semantic` pre-gate the replay tracker, so a receipt that fails
 * authorization, temporal, or revocation still consumes nonce/counter.
 */
export const REPLAY_PRE_GATES = PRE_REPLAY_GATES;

/**
 * The set of pre-axes that the chain axis observes. Mirrors `REPLAY_PRE_GATES`:
 * a receipt whose cryptographic or semantic axis fails is excluded from chain
 * linkage but a verifier-local failure (authorization / temporal / revocation)
 * does not exclude the receipt from chain evaluation.
 */
export const CHAIN_PRE_GATES = PRE_CHAIN_GATES;

// Internal-namespace export of the per-axis evaluator wrappers used by
// `verifyAttestation`. These are NOT part of the public package surface
// (this symbol is NOT re-exported by `packages/core/src/index.ts`) and
// downstream consumers must not depend on it. It exists solely so the
// in-tree test suite can exercise wrapper branches (e.g. the
// `"not_evaluated"` short-circuit when the cryptographic or semantic
// pre-gate failed) without forcing the test to construct a full envelope
// with each independent axis failure mode. The leading underscore and
// the `_INTERNALS` naming follow the same convention used by
// `replay-tracker-file.ts` for the same purpose.
export const _INTERNALS = {
  evalCryptographicAxis,
  evalSemanticAxis,
  evalAuthorizationAxis,
  evalTemporalAxis,
  evalRevocationAxis,
  evalReplayAxis,
  evalChainAxis,
  defaultReplayMode,
  defaultChainMode,
  bytesEqual,
  emitError,
} as const;
