// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol. Publication-manifest verification (binding addendum section 13; Part B R1). A manifest is canonical JSON;
// the Owner's dedicated publication key signs EXACTLY  "BB-PUBLICATION-MANIFEST-SIG-1" || 0x00 || manifest bytes  with Ed25519. This
// module only verifies; it never signs and never holds a private key.
import { ed25519Verify, sha256 } from "@blackbox/core";

export const PUBLICATION_MANIFEST_DOMAIN = "BB-PUBLICATION-MANIFEST-SIG-1";

/** The exact bytes the publication key signs. */
export function publicationManifestTbs(manifest: Uint8Array): Uint8Array {
  const d = new TextEncoder().encode(PUBLICATION_MANIFEST_DOMAIN);
  const out = new Uint8Array(d.length + 1 + manifest.length);
  out.set(d, 0); out[d.length] = 0; out.set(manifest, d.length + 1);
  return out;
}

const hex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

export interface PublicationManifestVerification {
  readonly ok: boolean;
  readonly reason: string | null;
  /** SHA-256 of the raw 32-byte public key: the fingerprint the authorization record publishes. */
  readonly keyFingerprint: string | null;
  readonly manifestSha256: string;
}

/**
 * Verify a publication manifest signature against the published key, and (when given) against the published fingerprint.
 * Fails closed: a key that is not 32 bytes, a signature that is not 64 bytes, a fingerprint mismatch or a bad signature.
 */
export function verifyPublicationManifest(manifest: Uint8Array, signature: Uint8Array, publicKey: Uint8Array, expectedFingerprintHex?: string): PublicationManifestVerification {
  const manifestSha256 = hex(sha256(manifest));
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== 32) return { ok: false, reason: "public key is not a 32-byte Ed25519 key", keyFingerprint: null, manifestSha256 };
  const keyFingerprint = hex(sha256(publicKey));
  if (expectedFingerprintHex !== undefined && expectedFingerprintHex.toLowerCase() !== keyFingerprint) return { ok: false, reason: "public key does not match the published fingerprint", keyFingerprint, manifestSha256 };
  if (!(signature instanceof Uint8Array) || signature.length !== 64) return { ok: false, reason: "signature is not 64 bytes", keyFingerprint, manifestSha256 };
  let ok = false;
  try { ok = ed25519Verify(publicationManifestTbs(manifest), signature, publicKey) === true; } catch { ok = false; }
  return ok ? { ok: true, reason: null, keyFingerprint, manifestSha256 } : { ok: false, reason: "signature does not verify over the domain-separated manifest bytes", keyFingerprint, manifestSha256 };
}
