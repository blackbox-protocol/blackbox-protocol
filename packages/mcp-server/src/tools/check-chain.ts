// SPDX-License-Identifier: Apache-2.0
//
// Tool: check_chain
//
// Wraps @blackbox/core's verifyAttestationSequence. Caller provides an
// ordered array of receipt envelopes (bounded by LIMITS.MAX_CHAIN_LENGTH)
// plus signerKeyId + trustAnchorBundle. Returns sequence-level chain
// verdict + per-receipt verdict summary.
//
// Rejects unbounded or oversized arrays with CHAIN_LIMIT_EXCEEDED before
// any cryptographic work happens.

import { verifyAttestationSequence } from "@blackbox/core";
import { LIMITS } from "../schemas/limits.ts";
import {
  decodeBytes,
  requireArray,
  requirePlainObject,
} from "../security/validate.ts";
import {
  NON_AUTHORITATIVE_CALLER_ANCHOR,
  parseKeyId,
  parseTrustAnchorBundle,
} from "./verify-receipt.ts";

export interface CheckChainResult {
  readonly chain: boolean | "not_evaluated";
  readonly composite: boolean;
  readonly receiptCount: number;
  readonly perReceiptComposite: ReadonlyArray<boolean>;
  readonly chainErrors: ReadonlyArray<{
    readonly code: string;
    readonly message: string;
  }>;
  /** GREEN-10 Item 2a: always false; the trust-anchor bundle is a tool-call argument (caller-supplied). */
  readonly authoritative: false;
  readonly authorityStatus: "AWAITING-U2";
  readonly trustAnchorSource: "CALLER_SUPPLIED";
}

export function checkChain(rawParams: unknown): CheckChainResult {
  const params = requirePlainObject(rawParams, "params");
  const receipts = requireArray(
    params["receipts"],
    "params.receipts",
    LIMITS.MAX_CHAIN_LENGTH,
    (item, l) => {
      const obj = requirePlainObject(item, l);
      return decodeBytes(
        obj["encoding"],
        obj["value"],
        l,
        LIMITS.MAX_RECEIPT_BYTES
      );
    }
  );
  const signerKeyId = parseKeyId(params["signerKeyId"], "params.signerKeyId");
  const trustAnchorBundle = parseTrustAnchorBundle(
    params["trustAnchorBundle"],
    "params.trustAnchorBundle"
  );
  const result = verifyAttestationSequence(
    receipts,
    signerKeyId,
    trustAnchorBundle,
    { context: { replayMode: "inspect" } }
  );
  return {
    chain: result.chain,
    composite: result.composite,
    receiptCount: result.receiptResults.length,
    perReceiptComposite: result.receiptResults.map((r) => r.composite),
    chainErrors: result.chainErrors.map((e) => ({
      code: e.code,
      message: e.message,
    })),
    ...NON_AUTHORITATIVE_CALLER_ANCHOR,
  };
}
