// SPDX-License-Identifier: Apache-2.0
// ECDSA P-256 (secp256r1) signature verification with SHA-256, in plain BigInt.
//
// Scope: verification only. Everything it handles is public data (message, signature, public key),
// so no constant-time property is claimed or needed. Signing is NOT implemented here: callers supply
// a signer (see issueEs256Attestation); the node-only helper in es256-node.ts uses node:crypto.
// No dependency beyond the SHA-256 already used by the package, so the module is safe for the
// browser build.
//
// Accepted signature form: raw r || s, 64 bytes (RFC 9053 section 2.1, ES256), with 1 <= r,s < n.
// Both the low-S and the high-S encoding of a signature are accepted (RFC 9053 does not forbid either).
// Accepted public key form: SEC1 uncompressed point, 65 bytes, 0x04 || X || Y, on the curve, X,Y < p.

import { sha256 } from "./primitives.ts";

const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
const GX = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n;
const GY = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n;

interface Jac {
  readonly x: bigint;
  readonly y: bigint;
  readonly z: bigint; // z = 0n is the point at infinity
}

const INF: Jac = { x: 1n, y: 1n, z: 0n };

function mod(a: bigint, m: bigint): bigint {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

// Modular inverse by the extended Euclidean algorithm. m is prime and a is not 0 mod m.
function inv(a: bigint, m: bigint): bigint {
  let t = 0n;
  let newT = 1n;
  let r = m;
  let newR = mod(a, m);
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  return mod(t, m);
}

function isInf(p: Jac): boolean {
  return p.z === 0n;
}

function double(p: Jac): Jac {
  if (isInf(p) || p.y === 0n) return INF;
  // a = -3 doubling (dbl-2001-b)
  const delta = mod(p.z * p.z, P);
  const gamma = mod(p.y * p.y, P);
  const beta = mod(p.x * gamma, P);
  const alpha = mod(3n * (p.x - delta) * (p.x + delta), P);
  const x3 = mod(alpha * alpha - 8n * beta, P);
  const z3 = mod((p.y + p.z) * (p.y + p.z) - gamma - delta, P);
  const y3 = mod(alpha * (4n * beta - x3) - 8n * gamma * gamma, P);
  return { x: x3, y: y3, z: z3 };
}

function add(p: Jac, q: Jac): Jac {
  if (isInf(p)) return q;
  if (isInf(q)) return p;
  const z1z1 = mod(p.z * p.z, P);
  const z2z2 = mod(q.z * q.z, P);
  const u1 = mod(p.x * z2z2, P);
  const u2 = mod(q.x * z1z1, P);
  const s1 = mod(p.y * q.z * z2z2, P);
  const s2 = mod(q.y * p.z * z1z1, P);
  const h = mod(u2 - u1, P);
  const r = mod(s2 - s1, P);
  if (h === 0n) {
    return r === 0n ? double(p) : INF;
  }
  const hh = mod(h * h, P);
  const hhh = mod(h * hh, P);
  const v = mod(u1 * hh, P);
  const x3 = mod(r * r - hhh - 2n * v, P);
  const y3 = mod(r * (v - x3) - s1 * hhh, P);
  const z3 = mod(p.z * q.z * h, P);
  return { x: x3, y: y3, z: z3 };
}

const G: Jac = { x: GX, y: GY, z: 1n };

// u1*G + u2*Q by simultaneous double-and-add (Shamir's trick).
function mulAdd(u1: bigint, u2: bigint, q: Jac): Jac {
  const gq = add(G, q);
  let acc: Jac = INF;
  const bits = Math.max(u1.toString(2).length, u2.toString(2).length);
  for (let i = bits - 1; i >= 0; i--) {
    acc = double(acc);
    const b1 = ((u1 >> BigInt(i)) & 1n) === 1n;
    const b2 = ((u2 >> BigInt(i)) & 1n) === 1n;
    if (b1 && b2) acc = add(acc, gq);
    else if (b1) acc = add(acc, G);
    else if (b2) acc = add(acc, q);
  }
  return acc;
}

function bytesToBig(b: Uint8Array): bigint {
  let v = 0n;
  for (const byte of b) v = (v << 8n) | BigInt(byte);
  return v;
}

/**
 * True iff `publicKey` is a SEC1 uncompressed P-256 point (65 bytes, 0x04 prefix) with both
 * coordinates below the field prime and satisfying y^2 = x^3 - 3x + b (mod p).
 * The point at infinity cannot be encoded in this form, so it is never valid.
 */
export function p256IsValidPublicKey(publicKey: Uint8Array): boolean {
  if (publicKey.length !== 65 || publicKey[0] !== 0x04) return false;
  const x = bytesToBig(publicKey.subarray(1, 33));
  const y = bytesToBig(publicKey.subarray(33, 65));
  if (x >= P || y >= P) return false;
  const lhs = mod(y * y, P);
  const rhs = mod(x * x * x - 3n * x + B, P);
  return lhs === rhs;
}

/**
 * ECDSA P-256 / SHA-256 verification. `signature` is raw r||s (64 bytes); `publicKey` is a
 * 65-byte uncompressed point. Returns false (never throws) for any malformed input.
 */
export function p256Verify(message: Uint8Array, signature: Uint8Array, publicKey: Uint8Array): boolean {
  if (signature.length !== 64) return false;
  if (!p256IsValidPublicKey(publicKey)) return false;
  const r = bytesToBig(signature.subarray(0, 32));
  const s = bytesToBig(signature.subarray(32, 64));
  if (r < 1n || r >= N || s < 1n || s >= N) return false;
  const e = bytesToBig(sha256(message)); // 256-bit hash, same width as n: no truncation
  const w = inv(s, N);
  const u1 = mod(e * w, N);
  const u2 = mod(r * w, N);
  const q: Jac = { x: bytesToBig(publicKey.subarray(1, 33)), y: bytesToBig(publicKey.subarray(33, 65)), z: 1n };
  const pt = mulAdd(u1, u2, q);
  if (isInf(pt)) return false;
  const zi = inv(pt.z, P);
  const x = mod(pt.x * zi * zi, P);
  return mod(x, N) === r;
}
