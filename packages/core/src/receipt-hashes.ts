// SPDX-License-Identifier: Apache-2.0
// Receipt hashes — chain-stable content hash + envelope identity hash.
//
// Two distinct hashes:
//
//   receiptContentHash = SHA-256(encodeDeterministic(chainCommitmentMap))
//     - stable across cosigner addition
//     - intended for use as `prev_hash` in future chain verification
//     - does NOT include signer list or signature bytes
//
//   receiptEnvelopeHash = SHA-256(encodeDeterministic(decoded fullCoseEnvelope))
//     - artifact-identity hash; changes if signature changes
//     - inspection / dedup only; MUST NOT be used for replay acceptance
//
// chainCommitment field list:
//
//   { receipt_version, alg, issuer_key_id, stream_id, prev_hash,
//     nonce, counter, timestamp, receipt_kind, payload_bytes }
//
// prev_hash normalization: absent and null both normalize to canonical CBOR null.

import { decode, encodeDeterministic } from "./cbor.ts";
import type { CborKey, CborValue } from "./cbor.ts";
import {
  CoseSign1ParseError,
  parseCoseSign,
  parseCoseSign1,
  parseProtectedHeaders,
} from "./cose.ts";
import { sha256 } from "./primitives.ts";
import { serializeKeyId } from "./types.ts";

// chainCommitment field names — these are the labels emitted in the
// canonical CBOR map that gets hashed for receiptContentHash.
const COMMIT_RECEIPT_VERSION = "receipt_version";
const COMMIT_ALG = "alg";
const COMMIT_ISSUER_KEY_ID = "issuer_key_id";
const COMMIT_STREAM_ID = "stream_id";
const COMMIT_PREV_HASH = "prev_hash";
const COMMIT_NONCE = "nonce";
const COMMIT_COUNTER = "counter";
const COMMIT_TIMESTAMP = "timestamp";
const COMMIT_RECEIPT_KIND = "receipt_kind";
const COMMIT_PAYLOAD_BYTES = "payload_bytes";

// Receipts are version 1. Future schema changes must bump this AND extend
// chainCommitment via an explicit, documented architectural amendment.
const RECEIPT_VERSION = 1;

// Default receipt_kind when the issuer does not supply one. Permitted text
// strings are caller-defined; the substrate does not enforce a vocabulary.
const DEFAULT_RECEIPT_KIND = "event";

/**
 * Optional override for the chain commitment's predecessor link.
 *
 * The current verifier supports only `prev_hash` absent / null (genesis form).
 * The same commitment shape is intended for future chain verification with a
 * concrete predecessor hash; both forms hash identically through this helper.
 */
export interface ChainCommitmentOverrides {
  /** Predecessor `receiptContentHash` bytes. Absent / null → canonical null. */
  readonly prevHash?: Uint8Array | null;
}

function extractBodyAndPayload(
  envelopeBytes: Uint8Array,
): { readonly bodyProtectedBytes: Uint8Array; readonly payload: Uint8Array } {
  // Try COSE_Sign1 first (legacy, single-signer). On parse failure, try
  // COSE_Sign (multi-signer). Both formats share the same body protected-
  // header schema and embed the payload at the same logical position, so
  // chainCommitment derived from either format is byte-identical when
  // body_protected and payload bytes match.
  try {
    const envelope = parseCoseSign1(envelopeBytes);
    return { bodyProtectedBytes: envelope.protectedHeaders, payload: envelope.payload };
  } catch (err1) {
    if (!(err1 instanceof CoseSign1ParseError)) throw err1;
    const multi = parseCoseSign(envelopeBytes);
    return { bodyProtectedBytes: multi.bodyProtectedHeaders, payload: multi.payload };
  }
}

function buildChainCommitmentMap(
  envelopeBytes: Uint8Array,
  overrides: ChainCommitmentOverrides | undefined,
): ReadonlyMap<CborKey, CborValue> {
  const { bodyProtectedBytes, payload } = extractBodyAndPayload(envelopeBytes);
  const headers = parseProtectedHeaders(bodyProtectedBytes);

  const issuerKeyId = serializeKeyId({
    issuerId: headers.issuerId,
    keyVersion: headers.keyVersion,
  });

  // Normalization rule: absent prev_hash and null prev_hash both collapse to
  // canonical CBOR null in the commitment.
  //
  // Precedence:
  //   1. caller-supplied overrides.prevHash wins (use case: pre-issuance hash
  //      preview, deterministic test fixtures).
  //   2. otherwise, derive from the receipt's protected-header prevHash.
  //   3. absent (key not present) and explicit null both normalize to null.
  let prevHashValue: CborValue;
  if (overrides !== undefined && Object.prototype.hasOwnProperty.call(overrides, "prevHash")) {
    prevHashValue = overrides.prevHash === null || overrides.prevHash === undefined
      ? null
      : overrides.prevHash;
  } else {
    prevHashValue = headers.prevHash === null || headers.prevHash === undefined
      ? null
      : headers.prevHash;
  }

  // streamId / receiptKind: legacy receipts may omit these. We commit an empty
  // text string for legacy receipts so `receiptContentHash` remains computable
  // for them; downstream chain verification (future work) will reject legacy
  // receipts at the replay axis via `LEGACY_STREAM_ID_MISSING` before chain
  // linkage is consulted.
  const streamIdValue = headers.streamId ?? "";
  const receiptKindValue = headers.receiptKind ?? DEFAULT_RECEIPT_KIND;

  const m = new Map<CborKey, CborValue>();
  m.set(COMMIT_RECEIPT_VERSION, RECEIPT_VERSION);
  m.set(COMMIT_ALG, headers.alg);
  m.set(COMMIT_ISSUER_KEY_ID, issuerKeyId);
  m.set(COMMIT_STREAM_ID, streamIdValue);
  m.set(COMMIT_PREV_HASH, prevHashValue);
  m.set(COMMIT_NONCE, headers.nonce);
  m.set(COMMIT_COUNTER, headers.counter);
  m.set(COMMIT_TIMESTAMP, headers.timestamp);
  m.set(COMMIT_RECEIPT_KIND, receiptKindValue);
  m.set(COMMIT_PAYLOAD_BYTES, payload);
  return m;
}

/**
 * Compute the stable, chain-stable content hash for a receipt.
 *
 * Stability guarantees:
 *   - independent of signer list or signature bytes (cosign-stable);
 *   - independent of unprotected header contents;
 *   - genesis-form: `prev_hash` absent or null normalizes to canonical CBOR null;
 *   - field order is canonical via deterministic CBOR map encoding.
 */
export function receiptContentHash(
  envelopeBytes: Uint8Array,
  overrides?: ChainCommitmentOverrides,
): Uint8Array {
  const m = buildChainCommitmentMap(envelopeBytes, overrides);
  return sha256(encodeDeterministic(m));
}

/**
 * Compute the artifact-identity hash over the entire envelope.
 *
 * MUST NOT be used for replay acceptance — the signature bytes are part of
 * the envelope, so cosigning mutates this hash. For chain linkage use
 * `receiptContentHash`, which is signer-list independent.
 */
export function receiptEnvelopeHash(envelopeBytes: Uint8Array): Uint8Array {
  // Decode + re-encode to canonical form so envelopes that arrived through a
  // non-canonical encoder still hash identically. The substrate's `decode`
  // enforces canonical input, so non-canonical envelopes throw before reaching
  // sha256.
  const decoded = decode(envelopeBytes);
  return sha256(encodeDeterministic(decoded));
}
