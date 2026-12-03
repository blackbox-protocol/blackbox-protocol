// SPDX-License-Identifier: Apache-2.0
// PEM key import for the CLI (node:crypto only).
//
// Private keys: PKCS#8 "PRIVATE KEY" for Ed25519 or P-256, and SEC1 "EC PRIVATE KEY" for P-256. Public keys: SPKI
// "PUBLIC KEY" for Ed25519 or P-256. Exactly one PEM block per file or string. Encrypted keys are refused (decrypt
// them first with a tool you trust); no passphrase is read. Any other key type or curve is refused.
//
// Best effort only: node:crypto holds its own copy of the key inside the KeyObject and the JWK export is a string,
// so the zeroing the CLI applies to the returned 32-byte buffer does not reach those copies.

import { createPrivateKey, createPublicKey } from "node:crypto";

export type PemPrivate = { readonly kind: "ed25519" | "p256"; readonly secret: Uint8Array };
export type PemPublic = { readonly kind: "ed25519" | "p256"; readonly bytes: Uint8Array };

const MAX_PEM_CHARS = 16384;

export function looksLikePem(text: string): boolean {
  return text.trimStart().startsWith("-----BEGIN ");
}

function assertSingleBlock(text: string, what: string): void {
  if (text.length > MAX_PEM_CHARS) {
    throw new Error(`${what}: PEM text exceeds ${String(MAX_PEM_CHARS)} characters`);
  }
  const begins = text.split("-----BEGIN ").length - 1;
  const ends = text.split("-----END ").length - 1;
  if (begins !== 1 || ends !== 1) {
    throw new Error(`${what}: PEM input must hold exactly one PEM block (found ${String(begins)} BEGIN and ${String(ends)} END lines)`);
  }
}

function b64urlToBytes(v: unknown, label: string, length: number): Uint8Array {
  if (typeof v !== "string") throw new Error(`${label}: missing from the key export`);
  const b = new Uint8Array(Buffer.from(v, "base64url"));
  if (b.length !== length) throw new Error(`${label}: expected ${String(length)} bytes; got ${String(b.length)}`);
  return b;
}

export function parsePrivateKeyPem(text: string): PemPrivate {
  assertSingleBlock(text, "private key");
  if (/-----BEGIN ENCRYPTED PRIVATE KEY-----/.test(text) || /Proc-Type:\s*4,ENCRYPTED/.test(text)) {
    throw new Error("private key PEM is encrypted; encrypted PEM keys are not supported (decrypt the key first)");
  }
  let jwk: { kty?: string; crv?: string; d?: unknown };
  try {
    jwk = createPrivateKey({ key: text, format: "pem" }).export({ format: "jwk" }) as { kty?: string; crv?: string; d?: unknown };
  } catch (err) {
    throw new Error(`private key PEM could not be read: ${(err as Error).message}`);
  }
  if (jwk.kty === "OKP" && jwk.crv === "Ed25519") {
    return { kind: "ed25519", secret: b64urlToBytes(jwk.d, "Ed25519 private key", 32) };
  }
  if (jwk.kty === "EC" && jwk.crv === "P-256") {
    return { kind: "p256", secret: b64urlToBytes(jwk.d, "P-256 private scalar", 32) };
  }
  throw new Error(`private key PEM holds an unsupported key (kty ${String(jwk.kty)}${jwk.crv !== undefined ? `, curve ${jwk.crv}` : ""}); only Ed25519 and P-256 are supported`);
}

export function parsePublicKeyPem(text: string): PemPublic {
  assertSingleBlock(text, "public key");
  let jwk: { kty?: string; crv?: string; x?: unknown; y?: unknown };
  try {
    jwk = createPublicKey({ key: text, format: "pem" }).export({ format: "jwk" }) as { kty?: string; crv?: string; x?: unknown; y?: unknown };
  } catch (err) {
    throw new Error(`public key PEM could not be read: ${(err as Error).message}`);
  }
  if (jwk.kty === "OKP" && jwk.crv === "Ed25519") {
    return { kind: "ed25519", bytes: b64urlToBytes(jwk.x, "Ed25519 public key", 32) };
  }
  if (jwk.kty === "EC" && jwk.crv === "P-256") {
    const out = new Uint8Array(65);
    out[0] = 0x04;
    out.set(b64urlToBytes(jwk.x, "P-256 public x", 32), 1);
    out.set(b64urlToBytes(jwk.y, "P-256 public y", 32), 33);
    return { kind: "p256", bytes: out };
  }
  throw new Error(`public key PEM holds an unsupported key (kty ${String(jwk.kty)}${jwk.crv !== undefined ? `, curve ${jwk.crv}` : ""}); only Ed25519 and P-256 are supported`);
}

/**
 * Reads a private key file's text as the CLI's 32-byte secret: PEM when `format` is "pem" (or "auto" and the text
 * begins with a PEM line), otherwise hex. `alg` is what the command will sign with; a key of the other type is refused.
 */
export function loadSecretKey(
  text: string,
  format: "auto" | "hex" | "pem",
  alg: "EdDSA" | "ES256" | "ESP256",
  hexDecoder: (s: string) => Uint8Array,
): Uint8Array {
  const usePem = format === "pem" || (format === "auto" && looksLikePem(text));
  if (!usePem) return hexDecoder(text.trim());
  if (!looksLikePem(text)) {
    throw new Error("--key-format pem was given but the key file is not PEM (it does not start with a -----BEGIN line)");
  }
  const k = parsePrivateKeyPem(text);
  if (k.kind === "p256" && alg === "EdDSA") {
    throw new Error("the PEM key is a P-256 key; sign it with --alg ES256 or ESP256");
  }
  if (k.kind === "ed25519" && alg !== "EdDSA") {
    throw new Error(`the PEM key is an Ed25519 key; it can only be used with --alg EdDSA, not ${alg}`);
  }
  return k.secret;
}
