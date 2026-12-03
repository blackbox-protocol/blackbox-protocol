// SPDX-License-Identifier: Apache-2.0
// Trust anchor bundle JSON serialization for the CLI.
//
// On-disk JSON shape:
//   {
//     "bundleVersion": <number>,
//     "authorizedIssuers": [{ "issuerId": <string>, "keyVersion": <number> }, ...],
//     "publicKeysByKeyId": { "<issuerId>:<keyVersion>": "<hex>" or an SPKI "PUBLIC KEY" PEM string, ... },
//     "revokedKeyIds": ["<issuerId>:<keyVersion>", ...]   (REQUIRED evidence: absent = missing = verification fails closed;
//                                                          an explicit [] means "nothing revoked")
//   }

import { p256IsValidPublicKey } from "@blackbox/core";
import type { KeyId, TrustAnchorBundle } from "@blackbox/core";

import { readBoundedFileText } from "./bounded-read.ts";
import { hexToBytes } from "./hex.ts";
import { looksLikePem, parsePublicKeyPem } from "./pem.ts";

interface BundleJson {
  readonly bundleVersion: number;
  readonly authorizedIssuers: ReadonlyArray<{ issuerId: string; keyVersion: number }>;
  readonly publicKeysByKeyId?: Readonly<Record<string, string>>;
  readonly revokedKeyIds?: ReadonlyArray<string>;
}

// Validate that an externally supplied key-id map name (e.g. a JSON object key
// in `publicKeysByKeyId` or an entry in `revokedKeyIds`) has the canonical
// "<issuerId>:<keyVersion>" shape. Fail-closed up front rather than relying on
// downstream lookup mismatch.
function validateKeyIdName(name: string, label: string): void {
  if (typeof name !== "string") {
    throw new Error(`bundle: ${label} must be a string; got ${typeof name}`);
  }
  if (name.length === 0) {
    throw new Error(`bundle: ${label} is empty`);
  }
  const lastColon = name.lastIndexOf(":");
  if (lastColon === -1) {
    throw new Error(
      `bundle: ${label} must be "<issuerId>:<keyVersion>"; got "${name}"`,
    );
  }
  const issuerId = name.slice(0, lastColon);
  if (issuerId.length === 0) {
    throw new Error(`bundle: ${label} issuerId is empty in "${name}"`);
  }
  const keyVersionStr = name.slice(lastColon + 1);
  if (keyVersionStr.length === 0) {
    throw new Error(`bundle: ${label} keyVersion is empty in "${name}"`);
  }
  if (!/^[0-9]+$/.test(keyVersionStr)) {
    throw new Error(
      `bundle: ${label} keyVersion must be a base-10 non-negative integer; got "${keyVersionStr}"`,
    );
  }
  const keyVersion = Number(keyVersionStr);
  if (!Number.isInteger(keyVersion) || keyVersion < 0 || !Number.isSafeInteger(keyVersion)) {
    throw new Error(
      `bundle: ${label} keyVersion must be a non-negative safe integer; got "${keyVersionStr}"`,
    );
  }
}

export function loadTrustAnchorBundle(path: string, maxBytes?: number): TrustAnchorBundle {
  const opts = maxBytes !== undefined ? { maxBytes, label: "bundle file" } : { label: "bundle file" };
  const text = readBoundedFileText(path, opts);
  const parsed: unknown = JSON.parse(text);
  if (typeof parsed !== "object" || parsed === null) {
    throw new Error("bundle: root must be an object");
  }
  const json = parsed as BundleJson;
  if (typeof json.bundleVersion !== "number" || !Number.isInteger(json.bundleVersion) || json.bundleVersion < 0) {
    throw new Error("bundle: bundleVersion must be a non-negative integer");
  }
  if (!Array.isArray(json.authorizedIssuers)) {
    throw new Error("bundle: authorizedIssuers must be an array");
  }
  const authorizedIssuers: KeyId[] = json.authorizedIssuers.map((k, idx) => {
    if (typeof k.issuerId !== "string" || typeof k.keyVersion !== "number") {
      throw new Error(`bundle: authorizedIssuers[${String(idx)}] must be { issuerId: string, keyVersion: number }`);
    }
    if (k.issuerId.length === 0) {
      throw new Error(`bundle: authorizedIssuers[${String(idx)}].issuerId is empty`);
    }
    if (!Number.isInteger(k.keyVersion) || k.keyVersion < 0 || !Number.isSafeInteger(k.keyVersion)) {
      throw new Error(`bundle: authorizedIssuers[${String(idx)}].keyVersion must be a non-negative safe integer`);
    }
    return { issuerId: k.issuerId, keyVersion: k.keyVersion };
  });
  const publicKeysByKeyId = new Map<string, Uint8Array>();
  for (const [keyIdStr, hex] of Object.entries(json.publicKeysByKeyId ?? {})) {
    validateKeyIdName(keyIdStr, `publicKeysByKeyId key "${keyIdStr}"`);
    if (typeof hex !== "string") {
      throw new Error(`bundle: publicKeysByKeyId[${keyIdStr}] must be a hex string or an SPKI "PUBLIC KEY" PEM string`);
    }
    let bytes: Uint8Array;
    if (looksLikePem(hex)) {
      try {
        bytes = parsePublicKeyPem(hex).bytes;
      } catch (err) {
        throw new Error(`bundle: publicKeysByKeyId[${keyIdStr}] ${(err as Error).message}`);
      }
    } else {
      bytes = hexToBytes(hex);
    }
    // 32 bytes = Ed25519 public key. 65 bytes = P-256 point (0x04 || X || Y) for ES256 / ESP256 receipts;
    // it must be on the curve. The receipt's own alg header decides which check is used at verification,
    // and a key of the other form never verifies (no key-type confusion).
    if (bytes.length !== 32 && bytes.length !== 65) {
      throw new Error(`bundle: publicKeysByKeyId[${keyIdStr}] must decode to 32 bytes (Ed25519) or 65 bytes (P-256 uncompressed point); got ${String(bytes.length)}`);
    }
    if (bytes.length === 65 && !p256IsValidPublicKey(bytes)) {
      throw new Error(`bundle: publicKeysByKeyId[${keyIdStr}] is 65 bytes but not a valid uncompressed P-256 point (0x04 prefix, on the curve)`);
    }
    publicKeysByKeyId.set(keyIdStr, bytes);
  }
  // R3 (Owner decision: stale/missing revocation evidence cannot confirm authorization): an ABSENT (or null)
  // revokedKeyIds is MISSING revocation evidence and is passed on as undefined, so verification fails closed with
  // REVOCATION_EVIDENCE_MISSING. An explicit empty array is valid evidence meaning "nothing revoked".
  const revokedKeyIdsRaw: unknown = json.revokedKeyIds ?? undefined;
  if (revokedKeyIdsRaw !== undefined && !Array.isArray(revokedKeyIdsRaw)) {
    throw new Error("bundle: revokedKeyIds must be an array if present");
  }
  if (revokedKeyIdsRaw !== undefined) {
    for (let i = 0; i < revokedKeyIdsRaw.length; i++) {
      validateKeyIdName(revokedKeyIdsRaw[i] as string, `revokedKeyIds[${String(i)}]`);
    }
  }
  return {
    bundleVersion: json.bundleVersion,
    authorizedIssuers,
    publicKeysByKeyId,
    ...(revokedKeyIdsRaw !== undefined ? { revokedKeyIds: new Set<string>(revokedKeyIdsRaw as ReadonlyArray<string>) } : {}),
  };
}
