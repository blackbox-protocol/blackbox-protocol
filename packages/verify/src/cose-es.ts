// SPDX-License-Identifier: Apache-2.0
//
// Verification of ECDSA-P-256 COSE_Sign1 (tag 18) signed plans, as used by the honesty-kit anchor.
//
// Why this exists (Stage 1 diagnosis): the shipped @blackbox/core verifier is EdDSA-only and rejects
// CBOR tags ("Tagged items not supported in this deterministic profile"), so the real signed plan
// (alg -9 ESP256, tag 18, payload = SHA-256 of the plan body) could not be verified offline. The
// signature itself is valid; the checker could not read it. This module adds a STRICT verifier for
// that format. It does not touch or relax the core verifier.
//
// Strictness: tag 18 required; exactly 4 elements; protected header must be a map with alg in
// {-9 ESP256, -7 ES256} (both = ECDSA P-256 / SHA-256, raw r||s); alg must not appear in the
// unprotected header; payload must be attached (no detached payload); signature exactly 64 bytes;
// anchor key must be an EC P-256 SPKI; optional kid pin; payload must equal SHA-256 of the plan bytes.
import { createHash, createPublicKey, verify as nodeVerify } from "node:crypto";
import { cborDecode, cborEncodeDeterministic } from "@blackbox/core";

export const ALG_ESP256 = -9;
export const ALG_ES256 = -7;

export interface EsPlanVerification {
  readonly ok: boolean;
  readonly reasons: ReadonlyArray<string>;
  readonly alg: number | null;
  readonly kidHex: string | null;
  readonly planSha256: string | null;
}

export interface EsPlanOptions {
  /** If given, the protected-header kid (hex) must equal this value. */
  readonly expectedKidHex?: string;
}

function fail(reason: string, alg: number | null = null, kidHex: string | null = null): EsPlanVerification {
  return { ok: false, reasons: [reason], alg, kidHex, planSha256: null };
}

const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");

export function verifyEsSignedPlan(cose: Uint8Array, planBytes: Uint8Array, anchorSpkiDer: Uint8Array, opts: EsPlanOptions = {}): EsPlanVerification {
  if (cose.length < 10 || cose[0] !== 0xd2) return fail("not a COSE_Sign1 (CBOR tag 18 required)");
  let arr: unknown;
  try {
    arr = cborDecode(cose.subarray(1));
  } catch (e) {
    return fail(`CBOR decode failed: ${e instanceof Error ? e.message : String(e)}`);
  }
  if (!Array.isArray(arr) || arr.length !== 4) return fail("COSE_Sign1 must be an array of exactly 4 elements");
  const [prot, unprot, payload, signature] = arr as [unknown, unknown, unknown, unknown];
  if (!(prot instanceof Uint8Array) || !(payload instanceof Uint8Array) || !(signature instanceof Uint8Array)) return fail("protected, payload and signature must be byte strings (detached payload is not accepted)");
  if (!(unprot instanceof Map)) return fail("unprotected header must be a map");
  if (unprot.has(1)) return fail("alg must not appear in the unprotected header");
  if (signature.length !== 64) return fail(`signature must be 64 bytes (raw r||s); got ${String(signature.length)}`);

  let header: unknown;
  try {
    header = cborDecode(prot);
  } catch (e) {
    return fail(`protected header decode failed: ${e instanceof Error ? e.message : String(e)}`);
  }
  if (!(header instanceof Map)) return fail("protected header must be a map");
  const alg = header.get(1);
  if (alg !== ALG_ESP256 && alg !== ALG_ES256) return fail(`unsupported alg ${String(alg)} (accepted: -9 ESP256, -7 ES256)`, typeof alg === "number" ? alg : null);
  const kid = header.get(4);
  const kidHex = kid instanceof Uint8Array ? hex(kid) : null;
  if (opts.expectedKidHex !== undefined && kidHex !== opts.expectedKidHex) return fail("kid does not match the pinned anchor kid", alg, kidHex);

  let key;
  try {
    key = createPublicKey({ key: Buffer.from(anchorSpkiDer), format: "der", type: "spki" });
  } catch (e) {
    return fail(`anchor key is not a valid SPKI: ${e instanceof Error ? e.message : String(e)}`, alg, kidHex);
  }
  if (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails?.namedCurve !== "prime256v1") return fail("anchor key is not an EC P-256 key", alg, kidHex);

  const sigStructure = cborEncodeDeterministic(["Signature1", prot, new Uint8Array(0), payload]);
  let sigOk = false;
  try {
    sigOk = nodeVerify("sha256", sigStructure, { key, dsaEncoding: "ieee-p1363" }, signature);
  } catch (e) {
    return fail(`signature verification error: ${e instanceof Error ? e.message : String(e)}`, alg, kidHex);
  }
  if (!sigOk) return fail("signature does not verify under the anchor key", alg, kidHex);

  const planSha = createHash("sha256").update(planBytes).digest("hex");
  if (hex(payload) !== planSha) return { ok: false, reasons: ["signed payload is not the SHA-256 of the supplied plan bytes"], alg, kidHex, planSha256: planSha };
  return { ok: true, reasons: [], alg, kidHex, planSha256: planSha };
}
