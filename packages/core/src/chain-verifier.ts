// SPDX-License-Identifier: Apache-2.0
// Chain verifier — sequence-mode verification of an ordered receipt list.
//
// The single-receipt verifier (`verifyAttestation`) handles `strict`,
// `genesis`, and `legacy` chain modes directly. `sequence` mode requires a
// list of envelopes and is therefore implemented as a separate entry point
// here. Each receipt in the list is run through `verifyAttestation` with
// `chainMode = "sequence"` so the per-receipt chain axis is `"not_evaluated"`;
// the sequence-level chain verdict is computed here and returned alongside
// the per-receipt verification results.
//
// Sequence-level chain verdict considers each consecutive pair
// `(envelopes[i-1], envelopes[i])`:
//   - chain identity must match: same issuerKeyId AND same stream_id.
//     Mismatch → STREAM_ID_MISMATCH at index i.
//   - mixed legacy/new transition: one of the pair has stream_id, the other
//     does not → CHAIN_BROKEN at index i.
//   - prev_hash linkage: envelopes[i].prev_hash must equal
//     receiptContentHash(envelopes[i-1]).
//       absent/null prev_hash on a non-first receipt → CHAIN_BROKEN.
//       bytes mismatch → PREV_HASH_MISMATCH.
//
// First receipt is treated as genesis or chain-continuation entry per
// `options.trustedPrevChainHeadHash` (same matrix as single-receipt strict).
//
// No state mutation. The sequence verifier is purely observational.

import { parseCoseSign1, parseProtectedHeaders } from "./cose.ts";
import type { ProtectedHeaders } from "./cose.ts";
import { receiptContentHash } from "./receipt-hashes.ts";
import { verifyAttestation } from "./verifier.ts";
import type {
  AxisError,
  ChainRejectionCode,
  KeyId,
  TrustAnchorBundle,
  VerificationContext,
  VerificationResult,
} from "./types.ts";

/**
 * Optional input to `verifyAttestationSequence`.
 *
 * - `context`: forwarded to each per-receipt `verifyAttestation` call. The
 *   sequence verifier overrides `context.chainMode` to `"sequence"` so per-
 *   receipt chain axis is `"not_evaluated"`; other context fields (replay
 *   tracker, temporal bounds, replay mode) are passed through unchanged.
 * - `trustedPrevChainHeadHash`: caller-supplied predecessor link for the
 *   FIRST receipt in the sequence. Undefined or null means the caller asserts
 *   no predecessor (envelopes[0] is treated as genesis).
 */
export interface SequenceVerificationOptions {
  readonly context?: VerificationContext | undefined;
  readonly trustedPrevChainHeadHash?: Uint8Array | null | undefined;
}

/**
 * Sequence-level verification result.
 *
 * - `receiptResults`: per-receipt `verifyAttestation` results in input order.
 *   Each per-receipt result has `chain = "not_evaluated"` because chain
 *   verdict is sequence-owned.
 * - `chain`: sequence-level chain verdict. `true` iff every pair links
 *   correctly AND chain identity is consistent across the sequence AND there
 *   is no mixed legacy/new transition.
 * - `chainErrors`: chain-specific errors emitted by the sequence verifier
 *   (these are NOT duplicated into per-receipt `perAxisErrors`).
 * - `composite`: AND of every per-receipt `composite` with `chain === true`.
 */
export interface SequenceVerificationResult {
  readonly receiptResults: ReadonlyArray<VerificationResult>;
  readonly chain: boolean | "not_evaluated";
  readonly composite: boolean;
  readonly chainErrors: ReadonlyArray<AxisError>;
}

function emitChainError(
  errors: Array<AxisError>,
  code: ChainRejectionCode | "ENVELOPE_PARSE_FAILED" | "PROTECTED_HEADERS_PARSE_FAILED",
  message: string,
): void {
  errors.push({ axis: "chain", code, message });
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

interface ParsedReceiptInfo {
  readonly headers: ProtectedHeaders;
  readonly contentHash: Uint8Array;
}

/**
 * Verify an ordered receipt sequence.
 *
 * Each receipt is verified individually via the canonical single-receipt
 * verifier with `chainMode = "sequence"` (per-receipt chain axis is
 * "not_evaluated"). The sequence-level chain verdict is computed by walking
 * consecutive pairs and asserting chain identity, legacy/new homogeneity,
 * and prev_hash linkage.
 *
 * The first receipt is treated as genesis OR chain-continuation per
 * `options.trustedPrevChainHeadHash` (same matrix as strict single-receipt
 * mode).
 *
 * Empty sequences return `chain = "not_evaluated"` and `composite = true` —
 * there is nothing to verify and nothing to reject.
 */
export function verifyAttestationSequence(
  envelopes: ReadonlyArray<Uint8Array>,
  signerKeyId: KeyId,
  trustAnchorBundle: TrustAnchorBundle,
  options?: SequenceVerificationOptions,
): SequenceVerificationResult {
  // Per-receipt context: force chainMode = "sequence" so each per-receipt
  // chain axis is "not_evaluated" (sequence verifier owns the verdict). The
  // per-receipt replay tracker plumbing carries through unchanged.
  const baseContext: VerificationContext = {
    ...(options?.context ?? {}),
    chainMode: "sequence",
  };

  const receiptResults: Array<VerificationResult> = [];
  const chainErrors: Array<AxisError> = [];

  // Empty sequence — nothing to verify.
  if (envelopes.length === 0) {
    return {
      receiptResults: [],
      chain: "not_evaluated",
      composite: true,
      chainErrors: [],
    };
  }

  // Run per-receipt verification.
  for (const envelope of envelopes) {
    receiptResults.push(verifyAttestation(envelope, signerKeyId, trustAnchorBundle, baseContext));
  }

  // Sequence-level chain verdict. Walk receipts in order, recording chain
  // identity (issuerKeyId, streamId) from the FIRST receipt, then validating
  // each subsequent receipt's identity, legacy/new homogeneity, and prev_hash
  // linkage against the predecessor.
  let chainPassed = true;

  // Parse each receipt's headers + content hash up-front. If a receipt has
  // bad headers, attribute the failure to the chain axis as a parse failure
  // (the per-receipt cryptographic/semantic axes have already attributed it
  // separately).
  const parsedInfos: Array<ParsedReceiptInfo | null> = [];
  for (let i = 0; i < envelopes.length; i++) {
    const env = envelopes[i] as Uint8Array;
    try {
      // parseCoseSign1 is implicit here via receiptContentHash; we re-parse
      // headers separately to access prevHash / streamId / issuerId.
      const contentHash = receiptContentHash(env);
      // Re-extract headers from the envelope. We must decode again because
      // receiptContentHash does not expose its parsed headers.
      const parsed = parseHeadersFromEnvelope(env);
      parsedInfos.push({ headers: parsed, contentHash });
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      emitChainError(
        chainErrors,
        "ENVELOPE_PARSE_FAILED",
        `sequence index ${String(i)}: ${reason}`,
      );
      parsedInfos.push(null);
      chainPassed = false;
    }
  }

  // First-receipt handling: chain-continuation vs genesis.
  if (parsedInfos[0] !== null && parsedInfos[0] !== undefined) {
    const first = parsedInfos[0];
    const trusted = options?.trustedPrevChainHeadHash;
    const trustedIsGenesisShaped = trusted === undefined || trusted === null;
    const receiptIsGenesisShaped =
      first.headers.prevHash === undefined || first.headers.prevHash === null;

    if (trustedIsGenesisShaped && !receiptIsGenesisShaped) {
      emitChainError(
        chainErrors,
        "ORPHAN_RECEIPT",
        "sequence index 0: first receipt has concrete prev_hash but caller supplied no trustedPrevChainHeadHash",
      );
      chainPassed = false;
    } else if (!trustedIsGenesisShaped && receiptIsGenesisShaped) {
      emitChainError(
        chainErrors,
        "CHAIN_BROKEN",
        "sequence index 0: caller supplied trustedPrevChainHeadHash but first receipt is genesis-shaped",
      );
      chainPassed = false;
    } else if (!trustedIsGenesisShaped && !receiptIsGenesisShaped) {
      if (!bytesEqual(trusted as Uint8Array, first.headers.prevHash as Uint8Array)) {
        emitChainError(
          chainErrors,
          "PREV_HASH_MISMATCH",
          "sequence index 0: first receipt prev_hash does not match caller-supplied trustedPrevChainHeadHash",
        );
        chainPassed = false;
      }
    }
  }

  // Consecutive-pair walk.
  for (let i = 1; i < parsedInfos.length; i++) {
    const prev = parsedInfos[i - 1];
    const cur = parsedInfos[i];
    if (prev === null || prev === undefined || cur === null || cur === undefined) {
      // Already attributed by the envelope-parse loop above.
      continue;
    }

    // Chain identity match: same issuerKeyId AND same streamId.
    const prevIssuer = prev.headers.issuerId;
    const prevKv = prev.headers.keyVersion;
    const curIssuer = cur.headers.issuerId;
    const curKv = cur.headers.keyVersion;
    const issuerKeyIdMatch = prevIssuer === curIssuer && prevKv === curKv;
    const streamIdEqualOrBothAbsent =
      prev.headers.streamId === cur.headers.streamId;
    const oneHasStreamOtherDoesNot =
      (prev.headers.streamId === undefined) !== (cur.headers.streamId === undefined);

    if (!issuerKeyIdMatch || (!streamIdEqualOrBothAbsent && !oneHasStreamOtherDoesNot)) {
      emitChainError(
        chainErrors,
        "STREAM_ID_MISMATCH",
        `sequence index ${String(i)}: chain identity (issuerKeyId, stream_id) differs from predecessor`,
      );
      chainPassed = false;
      continue;
    }

    // Mixed legacy/new transition: one has stream_id, the other does not.
    if (oneHasStreamOtherDoesNot) {
      emitChainError(
        chainErrors,
        "CHAIN_BROKEN",
        `sequence index ${String(i)}: mixed legacy/new transition (one receipt has stream_id, the other does not)`,
      );
      chainPassed = false;
      continue;
    }

    // prev_hash linkage.
    const expectedPrev = prev.contentHash;
    const curPrevHash = cur.headers.prevHash;
    if (curPrevHash === undefined || curPrevHash === null) {
      emitChainError(
        chainErrors,
        "CHAIN_BROKEN",
        `sequence index ${String(i)}: receipt has no prev_hash but predecessor exists in sequence`,
      );
      chainPassed = false;
      continue;
    }
    if (!bytesEqual(curPrevHash, expectedPrev)) {
      emitChainError(
        chainErrors,
        "PREV_HASH_MISMATCH",
        `sequence index ${String(i)}: receipt prev_hash does not match receiptContentHash(envelopes[${String(i - 1)}])`,
      );
      chainPassed = false;
      continue;
    }
  }

  // Composite: every per-receipt composite must be true AND sequence-level
  // chain must be true.
  let composite = chainPassed;
  for (const r of receiptResults) {
    if (!r.composite) {
      composite = false;
      break;
    }
  }

  return {
    receiptResults,
    chain: chainPassed,
    composite,
    chainErrors,
  };
}

// Local helper — re-parse headers from an envelope. Mirrors the parse used
// by receiptContentHash (which does the same internally) to avoid exposing
// new public surface for header extraction.
function parseHeadersFromEnvelope(envelopeBytes: Uint8Array): ProtectedHeaders {
  const envelope = parseCoseSign1(envelopeBytes);
  return parseProtectedHeaders(envelope.protectedHeaders);
}
