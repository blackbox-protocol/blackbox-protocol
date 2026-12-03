// SPDX-License-Identifier: Apache-2.0
//
// Shared test helpers for @blackbox/mcp-server.

import {
  ed25519PublicKey,
  receiptContentHash,
  serializeKeyId,
} from "@blackbox/core";
import type { KeyId, TrustAnchorBundle } from "@blackbox/core";
// S8-28 step 5: the internal legacy entry (stream ID optional); listed in packages/core/LEGACY-ISSUANCE-CALLERS.md
import { issueAttestation } from "../../core/src/index.ts";
// LEGACY BYTES on purpose: inputs with no stream ID (the deliberate legacy-receipt cases) come from the internal legacy entry;
// every input with a stream ID goes through public issuance.
import { issueAttestation as issueLegacyAttestation } from "../../core/src/legacy-issuance.ts";
import type { IssuanceInput } from "../../core/src/legacy-issuance.ts";

export function secretSeed(seed: number): Uint8Array {
  const k = new Uint8Array(32);
  for (let i = 0; i < 32; i++) k[i] = (seed + i + 1) & 0xff;
  return k;
}

export function nonceSeed(seed: number): Uint8Array {
  const n = new Uint8Array(16);
  for (let i = 0; i < 16; i++) n[i] = (seed * 13 + i + 7) & 0xff;
  return n;
}

export interface TestKey {
  readonly secretKey: Uint8Array;
  readonly publicKey: Uint8Array;
  readonly keyId: KeyId;
}

export function makeTestKey(
  seed: number,
  issuerId: string,
  keyVersion = 0
): TestKey {
  const sk = secretSeed(seed);
  return {
    secretKey: sk,
    publicKey: ed25519PublicKey(sk),
    keyId: { issuerId, keyVersion },
  };
}

export function makeTestBundle(...keys: TestKey[]): TrustAnchorBundle {
  const m = new Map<string, Uint8Array>();
  for (const k of keys) m.set(serializeKeyId(k.keyId), k.publicKey);
  return {
    bundleVersion: 0,
    authorizedIssuers: keys.map((k) => k.keyId),
    publicKeysByKeyId: m,
    revokedKeyIds: new Set<string>(),
  };
}

export function bytesToHex(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i++) {
    s += (b[i]! < 16 ? "0" : "") + b[i]!.toString(16);
  }
  return s;
}

export function issueTestReceipt(
  key: TestKey,
  bundleVersion: number,
  opts: {
    counter?: bigint;
    nonceSeedValue?: number;
    timestamp?: string;
    payload?: Uint8Array;
    streamId?: string;
    prevHash?: Uint8Array | null;
  } = {}
): Uint8Array {
  const input: IssuanceInput = {
    issuerId: key.keyId.issuerId,
    keyVersion: key.keyId.keyVersion,
    secretKey: key.secretKey,
    publicKey: key.publicKey,
    nonce: nonceSeed(opts.nonceSeedValue ?? 1),
    counter: opts.counter ?? 1n,
    timestamp: opts.timestamp ?? "2026-06-13T00:00:00Z",
    bundleVersion,
    payload: opts.payload ?? new Uint8Array([0xa0]),
    ...(opts.streamId !== undefined && { streamId: opts.streamId }),
    ...(opts.prevHash !== undefined && { prevHash: opts.prevHash }),
  };
  return input.streamId === undefined ? issueLegacyAttestation(input) : issueAttestation({ ...input, streamId: input.streamId });
}

export function chainHash(receipt: Uint8Array): Uint8Array {
  return receiptContentHash(receipt);
}

export function bundleToParams(bundle: TrustAnchorBundle): unknown {
  const obj: Record<string, unknown> = {
    bundleVersion: bundle.bundleVersion,
    authorizedIssuers: bundle.authorizedIssuers.map((k) => ({
      issuerId: k.issuerId,
      keyVersion: k.keyVersion,
    })),
  };
  if (bundle.publicKeysByKeyId) {
    const m: Record<string, string> = {};
    for (const [k, v] of bundle.publicKeysByKeyId.entries()) {
      m[k] = bytesToHex(v);
    }
    obj["publicKeysByKeyId"] = m;
  }
  if (bundle.revokedKeyIds) {
    obj["revokedKeyIds"] = Array.from(bundle.revokedKeyIds);
  }
  return obj;
}
