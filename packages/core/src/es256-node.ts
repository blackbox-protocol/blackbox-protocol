// SPDX-License-Identifier: Apache-2.0
// Node-only helper: an ES256 signer built on node:crypto, for use with issueEs256Attestation.
// Reachable as "@blackbox/core/es256-node". It is NOT part of the browser build (it imports
// node:crypto) and is not exported from the package root, the same arrangement as
// "@blackbox/core/replay-tracker-file".
//
// The signature is ECDSA P-256 over SHA-256 in the raw 64-byte r||s form (ieee-p1363).
// node:crypto draws a fresh random nonce for every signature, so signatures are not deterministic.

import { createECDH, createPrivateKey, sign as nodeSign } from "node:crypto";

export interface Es256KeyPair {
  /** 32-byte big-endian private scalar d. The caller owns this buffer and may zero it after use. */
  readonly privateScalar: Uint8Array;
  /** 65-byte SEC1 uncompressed public point, 0x04 || X || Y. */
  readonly publicKey: Uint8Array;
  /** Signs a message (SHA-256 is applied inside) and returns the 64-byte raw r||s signature. */
  readonly sign: (message: Uint8Array) => Uint8Array;
}

function build(privateScalar: Uint8Array, publicKey: Uint8Array): Es256KeyPair {
  const x = Buffer.from(publicKey.subarray(1, 33)).toString("base64url");
  const y = Buffer.from(publicKey.subarray(33, 65)).toString("base64url");
  const d = Buffer.from(privateScalar).toString("base64url");
  const key = createPrivateKey({ key: { kty: "EC", crv: "P-256", x, y, d }, format: "jwk" });
  return {
    privateScalar,
    publicKey,
    sign: (message: Uint8Array): Uint8Array =>
      new Uint8Array(nodeSign("sha256", message, { key, dsaEncoding: "ieee-p1363" })),
  };
}

/** Builds a signer from a 32-byte private scalar. Throws if the scalar is not in [1, n-1]. */
export function es256KeyPairFromPrivateScalar(privateScalar: Uint8Array): Es256KeyPair {
  if (privateScalar.length !== 32) {
    throw new Error(`ES256 private scalar must be 32 bytes; got ${String(privateScalar.length)}`);
  }
  const ecdh = createECDH("prime256v1");
  // setPrivateKey throws for 0 and for values at or above the group order.
  ecdh.setPrivateKey(Buffer.from(privateScalar));
  const publicKey = new Uint8Array(ecdh.getPublicKey(null, "uncompressed"));
  return build(privateScalar, publicKey);
}

/** Generates a fresh random P-256 key pair. Used for throwaway test keys. */
export function es256GenerateKeyPair(): Es256KeyPair {
  const ecdh = createECDH("prime256v1");
  ecdh.generateKeys();
  const privateScalar = new Uint8Array(32);
  const raw = ecdh.getPrivateKey();
  privateScalar.set(raw, 32 - raw.length);
  const publicKey = new Uint8Array(ecdh.getPublicKey(null, "uncompressed"));
  return build(privateScalar, publicKey);
}
