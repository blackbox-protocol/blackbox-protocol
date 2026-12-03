// SPDX-License-Identifier: Apache-2.0
// Primitive runtime activation.
//
// Wraps @noble/ed25519 + @noble/hashes (SHA-256/SHA-512) + the local
// deterministic CBOR codec under a stable API that the issuer + verifier
// share verbatim. Verifier symmetry: identical execution on both sides.
//
// No alternate algorithms, no negotiation, no remote calls.

import * as ed from "@noble/ed25519";
import { sha512 } from "@noble/hashes/sha2";
import { sha256 as nobleSha256 } from "@noble/hashes/sha2";

import { decode, encodeDeterministic } from "./cbor.ts";
import type { CborValue } from "./cbor.ts";

// noble/ed25519 v2.x is async-by-default. Bind the synchronous SHA-512 hook
// once at module load so issuer + verifier execute the synchronous path
// consistently.
const concat = (...arrays: Array<Uint8Array>): Uint8Array => {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
};

ed.etc.sha512Sync = (...messages: Array<Uint8Array>): Uint8Array => sha512(concat(...messages));

/**
 * Ed25519 sign.
 * Deterministic by construction (RFC 8032 §5.1.6); identical (message, key) →
 * identical signature.
 */
export function ed25519Sign(message: Uint8Array, privateKey: Uint8Array): Uint8Array {
  if (privateKey.length !== 32) {
    throw new Error(`Ed25519 secret key must be 32 bytes; got ${String(privateKey.length)}`);
  }
  return ed.sign(message, privateKey);
}

/**
 * Ed25519 verify.
 * Pure-function verifier symmetry.
 */
export function ed25519Verify(
  message: Uint8Array,
  signature: Uint8Array,
  publicKey: Uint8Array,
): boolean {
  if (signature.length !== 64) return false;
  if (publicKey.length !== 32) return false;
  try {
    return ed.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}

/**
 * Ed25519 public-key derivation from a 32-byte secret seed per RFC 8032 §5.1.5.
 */
export function ed25519PublicKey(privateKey: Uint8Array): Uint8Array {
  if (privateKey.length !== 32) {
    throw new Error(`Ed25519 secret key must be 32 bytes; got ${String(privateKey.length)}`);
  }
  return ed.getPublicKey(privateKey);
}

/**
 * SHA-256 hash.
 * Deterministic by construction.
 */
export function sha256(input: Uint8Array): Uint8Array {
  return nobleSha256(input);
}

/**
 * Deterministic CBOR encode.
 * RFC 8949 §4.2.1 core deterministic encoding + length-then-bytewise canonical
 * map key ordering.
 */
export function cborEncodeDeterministic(value: CborValue): Uint8Array {
  return encodeDeterministic(value);
}

/**
 * Deterministic CBOR decode.
 * Rejects indefinite-length items, reserved additional info, non-shortest
 * argument forms, non-canonical map ordering, and trailing bytes.
 */
export function cborDecode(bytes: Uint8Array): CborValue {
  return decode(bytes);
}

/**
 * Overwrites the supplied mutable byte buffer with zeros in place.
 *
 * Intended for best-effort cleanup of mutable secret-key buffers owned by
 * the caller after a signing operation completes. The buffer instance is
 * preserved (no reallocation) and its byteLength is unchanged; every byte
 * within [0, byteLength) is set to 0.
 *
 * This is a best-effort cleanup of buffers controlled by the caller. It
 * does not guarantee removal of all copies from the JavaScript runtime,
 * garbage collector, host environment, swap, debugger attachments, or any
 * underlying cryptographic provider.
 */
export function zeroizeSecretKey(buf: Uint8Array): void {
  buf.fill(0);
}
