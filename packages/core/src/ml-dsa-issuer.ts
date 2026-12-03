// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol.
// Core-internal ML-DSA issuance with a caller-chosen protected-header builder. NOT a package export: it is reached only by
// ./ml-dsa.ts (public issueMlDsaAttestation, which requires a stream ID) and by the internal legacy entry
// ./legacy-issuance.ts. Before 28 Nov 2026 this function was exported from "@blackbox/core/ml-dsa", so any caller could pass a
// builder that leaves stream_id out and mint a stream-less receipt through a public package path (S8-28 bypass).

import { buildCoseSign1, buildSigStructure, ML_DSA_SIZES } from "./cose.ts";
import { IssuanceError } from "./issuer.ts";
import type { HeaderBuilder } from "./issuer.ts";
import { requireVersion } from "./version-range.ts";
import type { LegacyMlDsaIssuanceInput } from "./types.ts";

const RFC3339_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/;

/**
 * Issue a single-signer ML-DSA receipt (COSE_Sign1, alg -48 / -49 / -50). Same protected headers, Sig_structure and
 * envelope as `issueAttestation`. The signature from `input.sign` must have the parameter set's length and must verify
 * under `input.publicKey` with `input.verify`, or no receipt is returned.
 */
export function issueMlDsaAttestationWith(build: HeaderBuilder, input: LegacyMlDsaIssuanceInput): Uint8Array {
  const size = ML_DSA_SIZES.get(input.alg);
  if (size === undefined) {
    throw new IssuanceError(`alg must be ML-DSA-44 (-48), ML-DSA-65 (-49) or ML-DSA-87 (-50); got ${String(input.alg)}`);
  }
  if (input.publicKey.length !== size.publicKey) {
    throw new IssuanceError(`publicKey must be ${String(size.publicKey)} bytes for ${size.name}; got ${String(input.publicKey.length)}`);
  }
  if (input.nonce.length !== 16) throw new IssuanceError(`nonce must be 16 bytes; got ${String(input.nonce.length)}`);
  if (input.counter < 0n) throw new IssuanceError("counter must be non-negative");
  if (!RFC3339_UTC.test(input.timestamp)) {
    throw new IssuanceError(`timestamp must be RFC3339 UTC with 'Z' suffix; got '${input.timestamp}'`);
  }
  // GREEN-12 Item 4: the shared validator (before: no upper bound).
  requireVersion("keyVersion", input.keyVersion, IssuanceError);
  requireVersion("bundleVersion", input.bundleVersion, IssuanceError);
  if (input.streamId !== undefined && input.streamId.length === 0) {
    throw new IssuanceError("streamId must be a non-empty text string when supplied");
  }
  if (input.receiptKind !== undefined && input.receiptKind.length === 0) {
    throw new IssuanceError("receiptKind must be a non-empty text string when supplied");
  }
  if (input.prevHash !== undefined && input.prevHash !== null && input.prevHash.length !== 32) {
    throw new IssuanceError(`prevHash must be 32 bytes when supplied as a byte string; got ${String(input.prevHash.length)}`);
  }
  const protectedBytes = build({
    alg: input.alg,
    issuerId: input.issuerId,
    keyVersion: input.keyVersion,
    nonce: input.nonce,
    counter: input.counter,
    timestamp: input.timestamp,
    bundleVersion: input.bundleVersion,
    streamId: input.streamId,
    receiptKind: input.receiptKind,
    prevHash: input.prevHash,
  });
  const sigStructure = buildSigStructure(protectedBytes, input.payload);
  const signature = input.sign(sigStructure);
  if (!(signature instanceof Uint8Array) || signature.length !== size.signature) {
    throw new IssuanceError(`sign() must return a ${String(size.signature)}-byte ${size.name} signature`);
  }
  let ok = false;
  try {
    ok = input.verify(input.alg, input.publicKey, sigStructure, signature) === true;
  } catch {
    ok = false;
  }
  if (!ok) throw new IssuanceError("signature returned by sign() does not verify under publicKey; no receipt issued");
  return buildCoseSign1(protectedBytes, input.payload, signature, input.emitTag18 === true ? { emitTag18: true } : undefined);
}

