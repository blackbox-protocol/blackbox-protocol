// SPDX-License-Identifier: Apache-2.0
// blackbox cosign — append a cosigner signature to an existing COSE_Sign
// multi-signer attestation envelope.
//
// The body protected headers and payload are NOT modified; the new signer's
// signature is computed over the canonical multi-signer Sig_structure
// (context "Signature") and appended to the signatures array.
//
// Cosigning a COSE_Sign1 envelope is NOT supported by this subcommand. The
// original signer's signature is over a different Sig_structure (context
// "Signature1") and cannot be transplanted; mint multi-signer envelopes
// from the start when cosigning is anticipated.

import { writeFileSync } from "node:fs";

import {
  cosignAttestationWithSecretKeyCleanup,
  cosignMixedAttestation,
  ed25519PublicKey,
  ES256_ALG,
  ESP256_ALG,
  parseCoseSign,
  parseProtectedHeaders,
  zeroizeSecretKey,
} from "@blackbox/core";
import type { CosignerInput } from "@blackbox/core";
import { es256KeyPairFromPrivateScalar } from "@blackbox/core/es256-node";

/** S8-28 step 4 (Owner ruling "a"): cosign cannot change the body protected headers, so an input that carries no stream ID is
 *  refused before anything is signed or written; otherwise the cosigned receipt keeps the input's stream ID. */
function requireInputStreamId(envelopeBytes: Uint8Array): void {
  const s = parseProtectedHeaders(parseCoseSign(envelopeBytes).bodyProtectedHeaders).streamId;
  if (typeof s !== "string" || s.length === 0) {
    throw new Error("the input envelope carries no stream ID: cosign keeps the input's stream ID and cannot add one; sign it again with --stream-id (nothing was written)");
  }
}

/**
 * Internal helper that owns the impl-owned cosigner secret-key buffer's
 * lifecycle.
 *
 * Accepts a freshly-created mutable `secretKey` Uint8Array plus the
 * remaining cosign parameters, performs the rest of the cosign operation
 * (length check, public-key derivation, COSE cosign, output write), and
 * always overwrites the supplied `secretKey` buffer with zeros in a finally
 * block — cleanup runs after both successful and failed cosigning.
 *
 * Exported for testing only. Public CLI behavior is unchanged.
 */
export function cosignWithImplOwnedKeyCleanup(
  secretKey: Uint8Array,
  params: {
    issuerId: string;
    keyVersion: number;
    envelopeBytes: Uint8Array;
    outputPath: string;
  },
): number {
  try {
    requireInputStreamId(params.envelopeBytes);
    if (secretKey.length !== 32) {
      throw new Error(
        `cosigner secret key must decode to 32 bytes; got ${String(secretKey.length)}`,
      );
    }
    const publicKey = ed25519PublicKey(secretKey);
    const cosigner: CosignerInput = {
      issuerId: params.issuerId,
      keyVersion: params.keyVersion,
      secretKey,
      publicKey,
    };
    const cosigned = cosignAttestationWithSecretKeyCleanup(
      params.envelopeBytes,
      cosigner,
    );
    writeFileSync(params.outputPath, cosigned);
    return cosigned.length;
  } finally {
    zeroizeSecretKey(secretKey);
  }
}

/**
 * ES256 / ESP256 counterpart of `cosignWithImplOwnedKeyCleanup`: the 32-byte P-256 private scalar signs through
 * node:crypto and the receipt block is appended with `cosignMixedAttestation`, which checks the signature against
 * the derived public key before the envelope is returned. The scalar buffer is zeroed in a finally block.
 */
export function cosignEs256WithImplOwnedKeyCleanup(
  secretKey: Uint8Array,
  alg: "ES256" | "ESP256",
  params: { issuerId: string; keyVersion: number; envelopeBytes: Uint8Array; outputPath: string },
): number {
  try {
    requireInputStreamId(params.envelopeBytes);
    if (secretKey.length !== 32) {
      throw new Error(`cosigner secret key must decode to 32 bytes; got ${String(secretKey.length)}`);
    }
    const kp = es256KeyPairFromPrivateScalar(secretKey);
    const cosigned = cosignMixedAttestation(params.envelopeBytes, {
      kind: "p256",
      issuerId: params.issuerId,
      keyVersion: params.keyVersion,
      publicKey: kp.publicKey,
      sign: kp.sign,
      alg: alg === "ES256" ? ES256_ALG : ESP256_ALG,
    });
    writeFileSync(params.outputPath, cosigned);
    return cosigned.length;
  } finally {
    zeroizeSecretKey(secretKey);
  }
}

import { ArgsError, flagValue, formatHelp, parseArgs, type FlagSpec } from "../util/args.ts";
import { DEFAULT_MAX_BYTES, parseMaxBytesFlag, readBoundedFile, readBoundedFileText } from "../util/bounded-read.ts";
import { hexToBytes } from "../util/hex.ts";
import { loadSecretKey } from "../util/pem.ts";

const SPECS: ReadonlyArray<FlagSpec> = [
  { name: "--input", required: true, takesValue: true, description: "path to an existing COSE_Sign envelope file" },
  { name: "--key", required: true, takesValue: true, description: "path to the cosigner's secret-key file (32 bytes as hex: an Ed25519 seed, or a P-256 private scalar with --alg ES256|ESP256; or one unencrypted PEM block)" },
  { name: "--alg", required: false, takesValue: true, description: "cosigner signature algorithm: EdDSA (default), ES256 (COSE -7) or ESP256 (COSE -9); the verifier bundle must hold a 32-byte Ed25519 key or a 65-byte P-256 point to match" },
  { name: "--key-format", required: false, takesValue: true, description: "key file format: auto (default; PEM when the file starts with -----BEGIN), hex or pem" },
  { name: "--issuer", required: true, takesValue: true, description: "cosigner issuer identifier string" },
  { name: "--key-version", required: false, takesValue: true, description: "cosigner key version (default: 0)" },
  { name: "--output", required: true, takesValue: true, description: "path to write the cosigned envelope to" },
  { name: "--max-bytes", required: false, takesValue: true, description: `max bytes per file read (default: ${String(DEFAULT_MAX_BYTES)})` },
];

function showHelp(): void {
  console.log(
    formatHelp(
      "blackbox cosign [options]",
      SPECS,
      "Append a cosigner signature to an existing COSE_Sign multi-signer attestation envelope.",
    ),
  );
}

function parseNonNegativeInt(s: string, label: string): number {
  const n = Number(s);
  if (!Number.isInteger(n) || n < 0 || !Number.isSafeInteger(n)) {
    throw new Error(`${label} must be a non-negative safe integer; got "${s}"`);
  }
  return n;
}

export function runCosign(argv: ReadonlyArray<string>): number {
  let args: ReturnType<typeof parseArgs>;
  try {
    args = parseArgs(argv, SPECS);
  } catch (err) {
    if (err instanceof ArgsError) {
      console.error(`error: ${err.message}`);
      console.error("");
      showHelp();
      return 2;
    }
    throw err;
  }
  if (args.flags.has("--help")) {
    showHelp();
    return 0;
  }
  try {
    const inputPath = flagValue(args, "--input")!;
    const keyPath = flagValue(args, "--key")!;
    const issuerId = flagValue(args, "--issuer")!;
    const keyVersion = parseNonNegativeInt(flagValue(args, "--key-version") ?? "0", "--key-version");
    const outputPath = flagValue(args, "--output")!;
    const maxBytes = parseMaxBytesFlag(flagValue(args, "--max-bytes"));

    const envelopeBytes = new Uint8Array(
      readBoundedFile(inputPath, { maxBytes, label: "input envelope file" }),
    );

    const algRaw = flagValue(args, "--alg") ?? "EdDSA";
    if (algRaw !== "EdDSA" && algRaw !== "ES256" && algRaw !== "ESP256") {
      throw new Error(`--alg must be EdDSA, ES256 or ESP256; got "${algRaw}"`);
    }
    const keyFormatRaw = flagValue(args, "--key-format") ?? "auto";
    if (keyFormatRaw !== "auto" && keyFormatRaw !== "hex" && keyFormatRaw !== "pem") {
      throw new Error(`--key-format must be auto, hex or pem; got "${keyFormatRaw}"`);
    }
    const secretKey = loadSecretKey(
      readBoundedFileText(keyPath, { maxBytes, label: "cosigner secret-key file" }),
      keyFormatRaw,
      algRaw,
      hexToBytes,
    );
    const params = { issuerId, keyVersion, envelopeBytes, outputPath };
    const cosignedLength =
      algRaw === "EdDSA"
        ? cosignWithImplOwnedKeyCleanup(secretKey, params)
        : cosignEs256WithImplOwnedKeyCleanup(secretKey, algRaw, params);
    console.log(`cosigned: wrote ${String(cosignedLength)} bytes to ${outputPath}`);
    return 0;
  } catch (err) {
    console.error(`error: ${(err as Error).message}`);
    return 1;
  }
}
