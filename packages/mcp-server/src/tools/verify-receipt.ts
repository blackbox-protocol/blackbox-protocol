// SPDX-License-Identifier: Apache-2.0
//
// Tool: verify_receipt
//
// Wraps @blackbox/core's verifyAttestation. Caller provides:
//   - receipt bytes (hex or base64)
//   - signerKeyId { issuerId, keyVersion }
//   - trustAnchorBundle { bundleVersion, authorizedIssuers[], publicKeysByKeyId{} }
//
// Returns the seven-axis verdict structure. Never collapses to a single
// boolean — per-axis verdicts and per-axis errors are surfaced verbatim.
// The replay axis is intentionally reported with replayMode = "inspect"
// so that absent-tracker callers see "not_evaluated" rather than a
// silent stateful side-effect.

import { verifyAttestation } from "@blackbox/core";
import type { KeyId, TrustAnchorBundle } from "@blackbox/core";
import { McpServerError, MCP_ERROR } from "../errors.ts";
import { LIMITS } from "../schemas/limits.ts";
import {
  bytesToHex,
  decodeBytes,
  requireArray,
  requireNonNegativeInteger,
  requirePlainObject,
  requireString,
} from "../security/validate.ts";

export interface VerifyReceiptResult {
  readonly axes: {
    readonly cryptographic: boolean;
    readonly semantic: boolean;
    readonly authorization: boolean;
    readonly temporal: boolean;
    readonly revocation: boolean;
    readonly replay: boolean | "not_evaluated";
    readonly chain: boolean | "not_evaluated";
  };
  readonly composite: boolean;
  readonly perAxisErrors: ReadonlyArray<{
    readonly axis: string;
    readonly code: string;
    readonly message: string;
  }>;
  /**
   * GREEN-10 Item 2a: always false. The verdict is computed from a trust-anchor bundle that is a tool-call argument (supplied by
   * the caller), so a caller can vouch for its own key; the replay axis is not evaluated. The result is data about the receipt
   * against that bundle, never an authoritative PASS. Authoritative results need authenticated server-side configuration (U2).
   */
  readonly authoritative: false;
  readonly authorityStatus: "AWAITING-U2";
  readonly trustAnchorSource: "CALLER_SUPPLIED";
}

/** GREEN-10 Item 2a: the label every result computed from a caller-supplied trust-anchor bundle carries. */
export const NON_AUTHORITATIVE_CALLER_ANCHOR = Object.freeze({
  authoritative: false as const,
  authorityStatus: "AWAITING-U2" as const,
  trustAnchorSource: "CALLER_SUPPLIED" as const,
});

export function verifyReceipt(rawParams: unknown): VerifyReceiptResult {
  const params = requirePlainObject(rawParams, "params");
  const receipt = requirePlainObject(params["receipt"], "params.receipt");
  const bytes = decodeBytes(
    receipt["encoding"],
    receipt["value"],
    "params.receipt",
    LIMITS.MAX_RECEIPT_BYTES
  );
  const signerKeyId = parseKeyId(params["signerKeyId"], "params.signerKeyId");
  const trustAnchorBundle = parseTrustAnchorBundle(
    params["trustAnchorBundle"],
    "params.trustAnchorBundle"
  );
  const result = verifyAttestation(bytes, signerKeyId, trustAnchorBundle, {
    replayMode: "inspect",
  });
  return {
    axes: { ...result.axes },
    composite: result.composite,
    perAxisErrors: result.perAxisErrors.map((e) => ({
      axis: String(e.axis),
      code: e.code,
      message: e.message,
    })),
    ...NON_AUTHORITATIVE_CALLER_ANCHOR,
  };
}

export function parseKeyId(value: unknown, label: string): KeyId {
  const obj = requirePlainObject(value, label);
  const issuerId = requireString(obj["issuerId"], `${label}.issuerId`, 256);
  const keyVersion = requireNonNegativeInteger(
    obj["keyVersion"],
    `${label}.keyVersion`
  );
  return { issuerId, keyVersion };
}

export function parseTrustAnchorBundle(
  value: unknown,
  label: string
): TrustAnchorBundle {
  const obj = requirePlainObject(value, label);
  const bundleVersion = requireNonNegativeInteger(
    obj["bundleVersion"],
    `${label}.bundleVersion`
  );
  const authorizedIssuers = requireArray(
    obj["authorizedIssuers"],
    `${label}.authorizedIssuers`,
    LIMITS.MAX_OBJECT_KEYS,
    (item, l) => parseKeyId(item, l)
  );
  const publicKeysByKeyIdInput = obj["publicKeysByKeyId"];
  let publicKeysByKeyId: ReadonlyMap<string, Uint8Array> | undefined;
  if (publicKeysByKeyIdInput !== undefined && publicKeysByKeyIdInput !== null) {
    const map = requirePlainObject(
      publicKeysByKeyIdInput,
      `${label}.publicKeysByKeyId`
    );
    const built = new Map<string, Uint8Array>();
    for (const [k, v] of Object.entries(map)) {
      if (typeof v !== "string") {
        throw new McpServerError(
          MCP_ERROR.MALFORMED_INPUT,
          `${label}.publicKeysByKeyId[${k}] must be a hex string`
        );
      }
      if (v.length === 0 || v.length > 256 || !/^[0-9a-fA-F]+$/.test(v)) {
        throw new McpServerError(
          MCP_ERROR.MALFORMED_INPUT,
          `${label}.publicKeysByKeyId[${k}] is not valid hex`
        );
      }
      const bytes = new Uint8Array(v.length / 2);
      for (let i = 0; i < bytes.length; i++) {
        bytes[i] = parseInt(v.substr(i * 2, 2), 16);
      }
      built.set(k, bytes);
    }
    publicKeysByKeyId = built;
  }
  const revokedKeyIdsInput = obj["revokedKeyIds"];
  let revokedKeyIds: ReadonlySet<string> | undefined;
  if (revokedKeyIdsInput !== undefined && revokedKeyIdsInput !== null) {
    const arr = requireArray(
      revokedKeyIdsInput,
      `${label}.revokedKeyIds`,
      LIMITS.MAX_OBJECT_KEYS,
      (item, l) => requireString(item, l, 256)
    );
    revokedKeyIds = new Set(arr);
  }
  const bundle: TrustAnchorBundle = {
    bundleVersion,
    authorizedIssuers,
    ...(publicKeysByKeyId !== undefined && { publicKeysByKeyId }),
    ...(revokedKeyIds !== undefined && { revokedKeyIds }),
  };
  return bundle;
}

export { bytesToHex };
