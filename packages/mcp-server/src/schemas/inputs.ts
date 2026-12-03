// SPDX-License-Identifier: Apache-2.0
//
// Input schemas (zod) for the five Blackbox MCP tools. The MCP SDK validates every tools/call against these
// before a handler runs and publishes them as the tool's JSON Schema. Every object is strict: an unknown key is
// a protocol-level InvalidParams error, so nothing is silently dropped (this matters for evaluate_gate, which must
// refuse a policy that carries code, source or fn fields).
//
// The handlers in ../tools still run their own validators on the parsed input. The two layers are intentionally
// redundant: the schemas describe the surface to clients, the handlers keep their own limits if called directly.

import { z } from "zod";
import { LIMITS } from "./limits.ts";

const AXES = ["cryptographic", "semantic", "authorization", "temporal", "revocation", "replay", "chain"] as const;

export const encodedBytes = z
  .object({
    encoding: z.enum(["hex", "base64"]).describe("how value is encoded"),
    value: z.string().max(LIMITS.MAX_BASE64_LENGTH).describe("the bytes, encoded as stated"),
  })
  .strict();

export const keyId = z
  .object({
    issuerId: z.string().min(1).max(256),
    keyVersion: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER),
  })
  .strict();

export const trustAnchorBundle = z
  .object({
    bundleVersion: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER),
    authorizedIssuers: z.array(keyId).max(LIMITS.MAX_OBJECT_KEYS),
    publicKeysByKeyId: z
      .record(z.string(), z.string().min(1).max(256).regex(/^[0-9a-fA-F]+$/, "hex string"))
      .optional()
      .describe('map of "<issuerId>:<keyVersion>" to a hex public key (32 bytes Ed25519, or a 65-byte P-256 point)'),
    revokedKeyIds: z.array(z.string().max(256)).max(LIMITS.MAX_OBJECT_KEYS).optional(),
  })
  .strict();

export const inspectReceiptInput = { receipt: encodedBytes };

export const verifyReceiptInput = {
  receipt: encodedBytes,
  signerKeyId: keyId,
  trustAnchorBundle,
};

export const checkReplayInput = {
  scope: z.object({ issuerKeyId: keyId, streamId: z.string().max(LIMITS.MAX_STRING_LENGTH) }).strict(),
  attempt: z
    .object({
      nonce: z.string().max(512),
      nonceEncoding: z.enum(["hex", "base64"]).optional(),
      counter: z.string().regex(/^[0-9]+$/).max(32).describe("decimal digits"),
    })
    .strict()
    .optional(),
};

export const checkChainInput = {
  receipts: z.array(encodedBytes).max(LIMITS.MAX_CHAIN_LENGTH),
  signerKeyId: keyId,
  trustAnchorBundle,
};

const axisBool = z.boolean();
const axisBoolOrNotEvaluated = z.union([z.boolean(), z.literal("not_evaluated")]);

export const evaluateGateInput = {
  verdict: z
    .object({
      axes: z
        .object({
          cryptographic: axisBool,
          semantic: axisBool,
          authorization: axisBool,
          temporal: axisBool,
          revocation: axisBool,
          replay: axisBoolOrNotEvaluated,
          chain: axisBoolOrNotEvaluated,
        })
        .strict(),
      composite: z.boolean(),
    })
    .strict(),
  policy: z.discriminatedUnion("kind", [
    z.object({ kind: z.literal("constant"), allow: z.boolean(), reason: z.string().max(512).optional() }).strict(),
    z.object({ kind: z.literal("require_axes"), axes: z.array(z.enum(AXES)).max(LIMITS.MAX_POLICY_AXES) }).strict(),
  ]),
};
