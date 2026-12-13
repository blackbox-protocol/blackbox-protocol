// SPDX-License-Identifier: Apache-2.0
// Multi-signer verifier (COSE_Sign per RFC 9052 §4.1).
//
// Result shape (per the locked design):
//   - per-signer cryptographic and semantic verdicts
//   - receipt-level authorization, temporal, revocation evaluated against
//     the body issuer (chain owner)
//   - receipt-level replay and chain axes
//   - composite = AND of all per-signer verdicts AND all receipt-level
//     verdicts (treating "not_evaluated" as non-failing for replay and
//     chain, mirroring the single-signer composite rule)
//
// Pre-replay / pre-chain gates: the replay and chain axes ONLY evaluate
// after EVERY per-signer cryptographic and semantic verdict has passed.
// This preserves the pre-gated replay mutation rule generalized to the
// multi-signer case — a receipt with any invalid signer cannot consume
// nonce/counter state or extend the chain.

import { lookupRevocation } from "./revocation-evidence.ts";
import { snapshotTrustAnchorBundleNoThrow } from "./identity-binding.ts";
import {
  buildMultiSignerSigStructure,
  CoseSign1ParseError,
  CoseSignParseError,
  ES256_ALG,
  ESP256_ALG,
  isEcdsaP256Alg,
  parseCoseSign,
  parseProtectedHeaders,
  parseSignerProtectedHeaders,
  RECEIPT_ALGS,
} from "./cose.ts";
import type {
  CoseSignatureBlock,
  MultiSignerAttestationEnvelope,
  ProtectedHeaders,
  SignerProtectedHeaders,
} from "./cose.ts";
import { p256Verify } from "./p256.ts";
import { ed25519Verify } from "./primitives.ts";
import { serializeKeyId } from "./types.ts";
import type {
  AxisError,
  ChainVerificationMode,
  KeyId,
  MultiSignerVerificationResult,
  PerSignerVerdict,
  ReplayVerificationMode,
  TrustAnchorBundle,
  VerificationContext,
} from "./types.ts";

const RFC3339_UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/;

function emit(
  errors: Array<AxisError>,
  axis: keyof import("./types.ts").AxisVerdicts,
  code: string,
  message: string,
): void {
  errors.push({ axis, code, message });
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

interface ParsedSigner {
  readonly index: number;
  readonly block: CoseSignatureBlock;
  readonly headers: SignerProtectedHeaders | null;
  readonly parseError: string | null;
}

function parseSigners(
  envelope: MultiSignerAttestationEnvelope,
): ReadonlyArray<ParsedSigner> {
  const out: Array<ParsedSigner> = [];
  for (let i = 0; i < envelope.signatures.length; i++) {
    const block = envelope.signatures[i] as CoseSignatureBlock;
    let headers: SignerProtectedHeaders | null = null;
    let parseError: string | null = null;
    try {
      headers = parseSignerProtectedHeaders(block.signProtectedHeaders);
    } catch (err) {
      parseError = err instanceof Error ? err.message : String(err);
    }
    out.push({ index: i, block, headers, parseError });
  }
  return out;
}

function evalPerSignerCryptographic(
  parsed: ParsedSigner,
  envelope: MultiSignerAttestationEnvelope,
  bundle: TrustAnchorBundle,
  bodyHeaders: ProtectedHeaders | null,
  errors: Array<AxisError>,
): boolean {
  // Cannot verify a signature without the body and the signer's protected
  // headers. Body parse failure is reflected receipt-wide; here we mirror
  // the failure into the signer's cryptographic verdict.
  if (bodyHeaders === null) {
    emit(
      errors,
      "cryptographic",
      "BODY_PROTECTED_HEADERS_PARSE_FAILED",
      `signer[${String(parsed.index)}] cannot be cryptographically verified — body protected headers do not parse`,
    );
    return false;
  }
  if (parsed.parseError !== null) {
    emit(
      errors,
      "cryptographic",
      "SIGNER_PROTECTED_HEADERS_PARSE_FAILED",
      `signer[${String(parsed.index)}] sign_protected parse failed: ${parsed.parseError}`,
    );
    return false;
  }
  const headers = parsed.headers as SignerProtectedHeaders;
  const signerKeyStr = serializeKeyId({
    issuerId: headers.issuerId,
    keyVersion: headers.keyVersion,
  });
  const publicKey =
    bundle.publicKeysByKeyId === undefined
      ? undefined
      : bundle.publicKeysByKeyId.get(signerKeyStr);
  if (publicKey === undefined) {
    emit(
      errors,
      "cryptographic",
      "PUBLIC_KEY_NOT_RESOLVED",
      `signer[${String(parsed.index)}] no public key bound for ${signerKeyStr} in trust anchor bundle`,
    );
    return false;
  }
  const sigStructure = buildMultiSignerSigStructure(
    envelope.bodyProtectedHeaders,
    parsed.block.signProtectedHeaders,
    envelope.payload,
  );
  // The algorithm is read from this signer's own sign_protected map, which its signature covers. The key form
  // must match it: ed25519Verify needs a 32-byte key and p256Verify a 65-byte point, so a key of the other
  // form never verifies (no key-type confusion).
  const ecdsa = isEcdsaP256Alg(headers.alg);
  const ok = ecdsa
    ? p256Verify(sigStructure, parsed.block.signature, publicKey)
    : ed25519Verify(sigStructure, parsed.block.signature, publicKey);
  if (!ok) {
    const name = headers.alg === ES256_ALG ? "ES256" : headers.alg === ESP256_ALG ? "ESP256" : "Ed25519";
    emit(
      errors,
      "cryptographic",
      "SIGNATURE_INVALID",
      `signer[${String(parsed.index)}] ${name} verification failed`,
    );
    return false;
  }
  return true;
}

function evalPerSignerSemantic(
  parsed: ParsedSigner,
  bodyHeaders: ProtectedHeaders | null,
  bodyParseError: string | null,
  bodyIssuerInSignerSet: boolean,
  bodyIssuerSignerAlg: number | null,
  errors: Array<AxisError>,
): boolean {
  let ok = true;
  // Body parse failure — every signer's semantic verdict mirrors the failure.
  if (bodyHeaders === null) {
    emit(
      errors,
      "semantic",
      "BODY_PROTECTED_HEADERS_PARSE_FAILED",
      `signer[${String(parsed.index)}] body protected headers parse failed: ${bodyParseError ?? "unknown"}`,
    );
    ok = false;
  }
  // Per-signer sign_protected parse failure.
  if (parsed.parseError !== null) {
    emit(
      errors,
      "semantic",
      "SIGNER_PROTECTED_HEADERS_PARSE_FAILED",
      `signer[${String(parsed.index)}] sign_protected parse failed: ${parsed.parseError}`,
    );
    ok = false;
  }
  if (parsed.headers !== null) {
    const h = parsed.headers;
    if (!RECEIPT_ALGS.includes(h.alg)) {
      emit(
        errors,
        "semantic",
        "SIGNER_PROTECTED_HEADERS_INVALID",
        `signer[${String(parsed.index)}] alg=${String(h.alg)} not EdDSA (-8), ES256 (-7) or ESP256 (-9)`,
      );
      ok = false;
    }
    if (h.issuerId.length === 0) {
      emit(
        errors,
        "semantic",
        "SIGNER_PROTECTED_HEADERS_INVALID",
        `signer[${String(parsed.index)}] issuer_id is empty`,
      );
      ok = false;
    }
    if (h.keyVersion < 0 || !Number.isInteger(h.keyVersion)) {
      emit(
        errors,
        "semantic",
        "SIGNER_PROTECTED_HEADERS_INVALID",
        `signer[${String(parsed.index)}] key_version is negative or non-integer`,
      );
      ok = false;
    }
  }
  // Body well-formedness checks (only meaningful when body parsed).
  if (bodyHeaders !== null) {
    if (!RECEIPT_ALGS.includes(bodyHeaders.alg)) {
      emit(
        errors,
        "semantic",
        "BODY_PROTECTED_HEADERS_INVALID",
        `signer[${String(parsed.index)}] body alg=${String(bodyHeaders.alg)} not EdDSA (-8), ES256 (-7) or ESP256 (-9)`,
      );
      ok = false;
    } else if (bodyIssuerSignerAlg !== null && bodyHeaders.alg !== bodyIssuerSignerAlg) {
      // The body header names the body issuer's algorithm; it must be the one that issuer's own signature block uses.
      emit(
        errors,
        "semantic",
        "BODY_PROTECTED_HEADERS_INVALID",
        `signer[${String(parsed.index)}] body alg=${String(bodyHeaders.alg)} does not match the body issuer's signer alg=${String(bodyIssuerSignerAlg)}`,
      );
      ok = false;
    }
    if (bodyHeaders.nonce.length !== 16) {
      emit(
        errors,
        "semantic",
        "BODY_PROTECTED_HEADERS_INVALID",
        `signer[${String(parsed.index)}] body nonce length ${String(bodyHeaders.nonce.length)} ≠ 16`,
      );
      ok = false;
    }
    if (bodyHeaders.issuerId.length === 0) {
      emit(
        errors,
        "semantic",
        "BODY_PROTECTED_HEADERS_INVALID",
        `signer[${String(parsed.index)}] body issuer_id is empty`,
      );
      ok = false;
    }
    if (bodyHeaders.keyVersion < 0) {
      emit(
        errors,
        "semantic",
        "BODY_PROTECTED_HEADERS_INVALID",
        `signer[${String(parsed.index)}] body key_version is negative`,
      );
      ok = false;
    }
    if (bodyHeaders.bundleVersion < 0) {
      emit(
        errors,
        "semantic",
        "BODY_PROTECTED_HEADERS_INVALID",
        `signer[${String(parsed.index)}] body bundle_version is negative`,
      );
      ok = false;
    }
    if (!bodyIssuerInSignerSet) {
      emit(
        errors,
        "semantic",
        "BODY_ISSUER_NOT_SIGNED",
        `signer[${String(parsed.index)}] body issuer (${bodyHeaders.issuerId}, ${String(bodyHeaders.keyVersion)}) is not present in the signatures array`,
      );
      ok = false;
    }
  }
  return ok;
}

function evalReceiptAuthorization(
  bodyHeaders: ProtectedHeaders | null,
  bundle: TrustAnchorBundle,
  errors: Array<AxisError>,
): boolean {
  if (bodyHeaders === null) {
    emit(
      errors,
      "authorization",
      "BODY_PROTECTED_HEADERS_PARSE_FAILED",
      "authorization axis: body protected headers do not parse",
    );
    return false;
  }
  if (bodyHeaders.bundleVersion !== bundle.bundleVersion) {
    emit(
      errors,
      "authorization",
      "ISSUER_NOT_AUTHORIZED",
      "bundle_version mismatch between body protected headers and trust anchor bundle",
    );
    return false;
  }
  const keyId: KeyId = {
    issuerId: bodyHeaders.issuerId,
    keyVersion: bodyHeaders.keyVersion,
  };
  const keyIdStr = serializeKeyId(keyId);
  // R3: authorization requires the issuer to be listed in authorizedIssuers; a key in
  // publicKeysByKeyId is key material only and never authorizes by itself.
  void keyIdStr;
  const ok = bundle.authorizedIssuers.some(
    (k) => k.issuerId === keyId.issuerId && k.keyVersion === keyId.keyVersion,
  );
  if (!ok) {
    emit(
      errors,
      "authorization",
      "ISSUER_NOT_AUTHORIZED",
      "(body issuer_id, key_version) not in trust anchor bundle",
    );
    return false;
  }
  return true;
}

function evalReceiptTemporal(
  bodyHeaders: ProtectedHeaders | null,
  context: VerificationContext | undefined,
  errors: Array<AxisError>,
): boolean {
  if (bodyHeaders === null) {
    emit(
      errors,
      "temporal",
      "BODY_PROTECTED_HEADERS_PARSE_FAILED",
      "temporal axis: body protected headers do not parse",
    );
    return false;
  }
  if (!RFC3339_UTC_RE.test(bodyHeaders.timestamp)) {
    emit(errors, "temporal", "TEMPORAL_AXIS_FAILED", "body timestamp is not RFC3339 UTC");
    return false;
  }
  const parsedTs = Date.parse(bodyHeaders.timestamp);
  if (Number.isNaN(parsedTs)) {
    emit(errors, "temporal", "TEMPORAL_AXIS_FAILED", "body timestamp does not parse");
    return false;
  }
  if (bodyHeaders.counter < 0n) {
    emit(errors, "temporal", "TEMPORAL_AXIS_FAILED", "body counter is negative");
    return false;
  }
  if (context !== undefined) {
    const keyIdStr = serializeKeyId({
      issuerId: bodyHeaders.issuerId,
      keyVersion: bodyHeaders.keyVersion,
    });
    const lastSeenCounter = context.lastSeenCounterByKeyId?.get(keyIdStr);
    if (lastSeenCounter !== undefined && bodyHeaders.counter <= lastSeenCounter) {
      emit(
        errors,
        "temporal",
        "TEMPORAL_AXIS_FAILED",
        "body counter <= last-seen counter for body issuer",
      );
      return false;
    }
    const lastSeenTimestamp = context.lastSeenTimestampByKeyId?.get(keyIdStr);
    if (lastSeenTimestamp !== undefined) {
      const lastParsed = Date.parse(lastSeenTimestamp);
      if (!Number.isNaN(lastParsed) && parsedTs < lastParsed) {
        emit(
          errors,
          "temporal",
          "TEMPORAL_AXIS_FAILED",
          "body timestamp < last-seen timestamp for body issuer",
        );
        return false;
      }
    }
  }
  return true;
}

function evalReceiptRevocation(
  bodyHeaders: ProtectedHeaders | null,
  signers: ReadonlyArray<ParsedSigner>,
  bundle: TrustAnchorBundle,
  errors: Array<AxisError>,
): boolean {
  if (bodyHeaders === null) {
    emit(
      errors,
      "revocation",
      "BODY_PROTECTED_HEADERS_PARSE_FAILED",
      "revocation axis: body protected headers do not parse",
    );
    return false;
  }
  if (bundle.revokedKeyIds === undefined) {
    // R3: missing revocation evidence cannot confirm the axis (fail closed).
    emit(
      errors,
      "revocation",
      "REVOCATION_EVIDENCE_MISSING",
      "trust anchor bundle carries no revocation set; missing revocation evidence cannot confirm the axis",
    );
    return false;
  }
  const keyIdStr = serializeKeyId({
    issuerId: bodyHeaders.issuerId,
    keyVersion: bodyHeaders.keyVersion,
  });
  // W1-REVOKE-NEG: check the whole signer set's lookups first; invalid revocation data (wrong shape, a has() that throws)
  // fails closed with its own code and never throws out of the verifier.
  const allKeyIds = [keyIdStr];
  for (const s of signers) {
    if (s.headers !== null) allKeyIds.push(serializeKeyId({ issuerId: s.headers.issuerId, keyVersion: s.headers.keyVersion }));
  }
  if (lookupRevocation(bundle.revokedKeyIds, allKeyIds) === "INVALID") {
    emit(
      errors,
      "revocation",
      "REVOCATION_EVIDENCE_INVALID",
      "trust anchor bundle's revocation set is not a usable set (wrong shape, or its lookup failed); invalid revocation evidence cannot confirm the axis",
    );
    return false;
  }
  let ok = true;
  if (bundle.revokedKeyIds.has(keyIdStr)) {
    emit(
      errors,
      "revocation",
      "KEY_REVOKED",
      "(body issuer_id, key_version) present in trust anchor revocation set",
    );
    ok = false;
  }
  // Every signature entry in the COSE_Sign array contributes a key id. A
  // revoked key anywhere in the signer set fails the receipt-level
  // revocation axis (R repair B.6; semantics: ANY revoked signer fails).
  for (const s of signers) {
    if (s.headers === null) continue;
    const signerKeyStr = serializeKeyId({
      issuerId: s.headers.issuerId,
      keyVersion: s.headers.keyVersion,
    });
    if (signerKeyStr === keyIdStr) continue;
    if (bundle.revokedKeyIds.has(signerKeyStr)) {
      emit(
        errors,
        "revocation",
        "KEY_REVOKED",
        `signer[${String(s.index)}] (issuer_id, key_version) present in trust anchor revocation set`,
      );
      ok = false;
    }
  }
  return ok;
}

function defaultReplayMode(context: VerificationContext | undefined): ReplayVerificationMode {
  // R-8 verifier half (Owner ruling A1, 5 Dec 2026): same rule as verifier.ts. Unrecognised values fail closed as "strict";
  // an absent replayMode keeps the documented default "legacy" (Owner's pending ruling).
  const m: unknown = context?.replayMode;
  if (m === undefined || m === null) return "legacy";
  return m === "strict" || m === "inspect" || m === "legacy" ? m : "strict";
}

function defaultChainMode(context: VerificationContext | undefined): ChainVerificationMode {
  return context?.chainMode ?? "legacy";
}

function evalReceiptReplay(
  bodyHeaders: ProtectedHeaders | null,
  preGatesPassed: boolean,
  context: VerificationContext | undefined,
  errors: Array<AxisError>,
): boolean | "not_evaluated" {
  const mode = defaultReplayMode(context);
  if (!preGatesPassed || bodyHeaders === null) {
    return "not_evaluated";
  }
  if (bodyHeaders.streamId === undefined) {
    if (mode === "strict") {
      emit(
        errors,
        "replay",
        "LEGACY_STREAM_ID_MISSING",
        "receipt has no stream_id; legacy receipts cannot be replay-tracked under strict mode",
      );
      return false;
    }
    emit(
      errors,
      "replay",
      "LEGACY_STREAM_ID_MISSING",
      "receipt has no stream_id; replay axis not evaluated (legacy / inspect mode)",
    );
    return "not_evaluated";
  }
  if (context?.replayTracker === undefined) {
    if (mode === "strict") {
      emit(
        errors,
        "replay",
        "REPLAY_TRACKER_UNAVAILABLE",
        "no replay tracker supplied in VerificationContext under strict mode",
      );
      return false;
    }
    // R-8 verifier half (S8-28; Owner ruling A1, 5 Dec 2026): explicit "legacy" may not pass a stream_id receipt without a tracker.
    if (context?.replayMode === "legacy") {
      emit(
        errors,
        "replay",
        "REPLAY_TRACKER_UNAVAILABLE",
        "explicit replayMode legacy cannot accept a receipt that carries stream_id without a replay tracker (S8-28)",
      );
      return false;
    }
    emit(
      errors,
      "replay",
      "REPLAY_TRACKER_UNAVAILABLE",
      "no replay tracker supplied in VerificationContext; replay axis not evaluated",
    );
    return "not_evaluated";
  }
  const scope = {
    issuerKeyId: { issuerId: bodyHeaders.issuerId, keyVersion: bodyHeaders.keyVersion },
    streamId: bodyHeaders.streamId,
  } as const;
  // R3: a throwing tracker is a clean replay-axis failure (never an exception, never an accept).
  let verdict: ReturnType<typeof context.replayTracker.recordReplayAttempt>;
  try {
    verdict = context.replayTracker.recordReplayAttempt(scope, bodyHeaders.nonce, bodyHeaders.counter);
  } catch (err) {
    emit(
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
  emit(errors, "replay", verdict.reason, `replay tracker rejected with code ${verdict.reason}`);
  return false;
}

function evalReceiptChain(
  bodyHeaders: ProtectedHeaders | null,
  preGatesPassed: boolean,
  context: VerificationContext | undefined,
  errors: Array<AxisError>,
): boolean | "not_evaluated" {
  const mode = defaultChainMode(context);
  if (!preGatesPassed || bodyHeaders === null) {
    return "not_evaluated";
  }
  if (mode === "legacy" || mode === "sequence") {
    return "not_evaluated";
  }
  const receiptIsGenesisShaped =
    bodyHeaders.prevHash === undefined || bodyHeaders.prevHash === null;
  if (mode === "genesis") {
    if (receiptIsGenesisShaped) return true;
    emit(
      errors,
      "chain",
      "ORPHAN_RECEIPT",
      "receipt carries a concrete prev_hash but no predecessor context (genesis mode)",
    );
    return false;
  }
  // strict
  const trusted = context?.trustedPrevChainHeadHash;
  const trustedIsGenesisShaped = trusted === undefined || trusted === null;
  if (trustedIsGenesisShaped && receiptIsGenesisShaped) return true;
  if (trustedIsGenesisShaped && !receiptIsGenesisShaped) {
    emit(
      errors,
      "chain",
      "ORPHAN_RECEIPT",
      "receipt carries a concrete prev_hash but caller supplied no trustedPrevChainHeadHash",
    );
    return false;
  }
  if (!trustedIsGenesisShaped && receiptIsGenesisShaped) {
    emit(
      errors,
      "chain",
      "CHAIN_BROKEN",
      "caller supplied a trustedPrevChainHeadHash but receipt is genesis-shaped (no prev_hash)",
    );
    return false;
  }
  if (!bytesEqual(trusted as Uint8Array, bodyHeaders.prevHash as Uint8Array)) {
    emit(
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
 * Verify a multi-signer (COSE_Sign per RFC 9052 §4.1) attestation.
 *
 * Per-signer axes:
 *   - cryptographic: that signer's signature verifies against their resolved
 *     public key from the trust anchor bundle.
 *   - semantic: that signer's sign_protected is well-formed AND the body
 *     protected headers are well-formed AND the body issuer is present in
 *     the signatures array (integrity rule: chain owner must self-attest).
 *
 * Receipt-level axes (against the body issuer):
 *   - authorization: body issuer is in the trust anchor bundle (authorized
 *     issuers; a key in publicKeysByKeyId alone does not authorize) AND bundle_version matches.
 *   - temporal: body timestamp / counter validate against optional context.
 *   - revocation: body issuer key id is not in the revocation set.
 *   - replay: as in single-signer; gated by ALL per-signer crypto+semantic.
 *   - chain: as in single-signer; gated by ALL per-signer crypto+semantic.
 *
 * Composite: AND of all per-signer cryptographic + semantic + the five
 * receipt-level axes (treating "not_evaluated" as non-failing on replay
 * and chain).
 *
 * Envelope parse failure broadcasts ENVELOPE_PARSE_FAILED across all axes
 * with `perSigner` returned as an empty array; replay and chain are FALSE
 * (NOT "not_evaluated") because the envelope is unparseable.
 */
export function verifyMultiSignerReceipt(
  attestationBytes: Uint8Array,
  trustAnchorBundle: TrustAnchorBundle,
  context?: VerificationContext,
): MultiSignerVerificationResult {
  const receiptErrors: Array<AxisError> = [];
  // W1-REG-01b / W1-REG-01c (Chair final directive A1, A3): every authority-bearing trust input is read ONCE, here, into one
  // validated, independently owned snapshot used for every signer; malformed authority input never throws (identity-binding.ts).
  const trust = snapshotTrustAnchorBundleNoThrow(trustAnchorBundle);
  const trusted = trust.bundle;

  let envelope: MultiSignerAttestationEnvelope | null = null;
  let parseReason: string | null = null;
  try {
    envelope = parseCoseSign(attestationBytes);
  } catch (err) {
    parseReason =
      err instanceof CoseSignParseError
        ? err.message
        : err instanceof CoseSign1ParseError
          ? `envelope is not COSE_Sign (looks like COSE_Sign1): ${err.message}`
          : err instanceof Error
            ? err.message
            : String(err);
  }

  if (envelope === null) {
    const reason = parseReason ?? "envelope parse failed";
    const axesForEnvelopeFail: ReadonlyArray<keyof import("./types.ts").AxisVerdicts> = [
      "cryptographic",
      "semantic",
      "authorization",
      "temporal",
      "revocation",
      "replay",
      "chain",
    ];
    for (const axis of axesForEnvelopeFail) {
      emit(receiptErrors, axis, "ENVELOPE_PARSE_FAILED", reason);
    }
    return {
      perSigner: [],
      authorization: false,
      temporal: false,
      revocation: false,
      replay: false,
      chain: false,
      receiptPerAxisErrors: receiptErrors,
      composite: false,
    };
  }

  // Parse body protected headers (best-effort; failures propagate into
  // per-signer semantic + cryptographic verdicts).
  let bodyHeaders: ProtectedHeaders | null = null;
  let bodyParseError: string | null = null;
  try {
    bodyHeaders = parseProtectedHeaders(envelope.bodyProtectedHeaders);
  } catch (err) {
    bodyParseError = err instanceof Error ? err.message : String(err);
  }

  // Parse each signer's protected headers (best-effort; failures stay
  // attached to that signer).
  const parsedSigners = parseSigners(envelope);

  // Body-issuer-must-sign integrity check (D5 of the design): the body
  // issuer's (issuer_id, key_version) must appear as some signer's
  // sign_protected identity.
  const bodyIssuerInSignerSet =
    bodyHeaders === null
      ? false
      : parsedSigners.some(
          (s) =>
            s.headers !== null &&
            s.headers.issuerId === bodyHeaders!.issuerId &&
            s.headers.keyVersion === bodyHeaders!.keyVersion,
        );

  const bodyIssuerSigner =
    bodyHeaders === null
      ? undefined
      : parsedSigners.find(
          (s) =>
            s.headers !== null &&
            s.headers.issuerId === bodyHeaders!.issuerId &&
            s.headers.keyVersion === bodyHeaders!.keyVersion,
        );
  const bodyIssuerSignerAlg = bodyIssuerSigner?.headers?.alg ?? null;

  const perSigner: Array<PerSignerVerdict> = [];
  for (const parsed of parsedSigners) {
    const errs: Array<AxisError> = [];
    const cryptographic = evalPerSignerCryptographic(
      parsed,
      envelope,
      trusted,
      bodyHeaders,
      errs,
    );
    const semantic = evalPerSignerSemantic(
      parsed,
      bodyHeaders,
      bodyParseError,
      bodyIssuerInSignerSet,
      bodyIssuerSignerAlg,
      errs,
    );
    // Derive a stable signerKeyId for the result. If sign_protected parse
    // failed, expose ("?", -1) as a sentinel so downstream callers can
    // identify the slot without crashing.
    const signerKeyId: KeyId =
      parsed.headers === null
        ? { issuerId: "?", keyVersion: -1 }
        : { issuerId: parsed.headers.issuerId, keyVersion: parsed.headers.keyVersion };
    perSigner.push({
      signerKeyId,
      cryptographic,
      semantic,
      perAxisErrors: errs,
    });
  }

  // Receipt-level axes.
  let authorization = evalReceiptAuthorization(bodyHeaders, trusted, receiptErrors);
  for (const r of trust.refused) {
    emit(receiptErrors, "authorization", "ISSUER_NOT_AUTHORIZED", `trust anchor bundle input refused (${r.field}): ${r.cause}; fails closed`);
    authorization = false;
  }
  const temporal = evalReceiptTemporal(bodyHeaders, context, receiptErrors);
  const revocation = evalReceiptRevocation(bodyHeaders, parsedSigners, trusted, receiptErrors);

  // Pre-replay / pre-chain gates: ALL per-signer crypto AND semantic must
  // pass before replay or chain evaluates. This generalizes the established
  // pre-replay rule to the multi-signer case.
  const allPerSignerCryptoPasses = perSigner.every((p) => p.cryptographic);
  const allPerSignerSemanticPasses = perSigner.every((p) => p.semantic);
  const preGatesPassed =
    perSigner.length > 0 && allPerSignerCryptoPasses && allPerSignerSemanticPasses;

  // R repair B.5: a receipt failing a verifier-local axis does not consume tracker state by default.
  const replayGate =
    preGatesPassed &&
    ((context?.replayConsumption ?? "after-all-local-axes") === "after-signature-and-schema" ||
      (authorization && temporal && revocation));
  const replay = evalReceiptReplay(bodyHeaders, replayGate, context, receiptErrors);
  const chain = evalReceiptChain(bodyHeaders, preGatesPassed, context, receiptErrors);

  const composite =
    perSigner.length > 0 &&
    allPerSignerCryptoPasses &&
    allPerSignerSemanticPasses &&
    authorization &&
    temporal &&
    revocation &&
    (replay === true || replay === "not_evaluated") &&
    (chain === true || chain === "not_evaluated");

  return {
    perSigner,
    authorization,
    temporal,
    revocation,
    replay,
    chain,
    receiptPerAxisErrors: receiptErrors,
    composite,
  };
}
