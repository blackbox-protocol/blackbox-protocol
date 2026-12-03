// SPDX-License-Identifier: Apache-2.0
// blackbox sign — issue a signed COSE_Sign1 envelope over a payload.

import { randomBytes } from "node:crypto";
import { writeFileSync } from "node:fs";

import {
  ed25519PublicKey,
  ES256_ALG,
  ESP256_ALG,
  issueAttestationWithSecretKeyCleanup,
  issueEs256Attestation,
  zeroizeSecretKey,
} from "@blackbox/core";
import type { IssuanceInput } from "@blackbox/core";
import { es256KeyPairFromPrivateScalar } from "@blackbox/core/es256-node";


/** S8-28 step 4 (Owner ruling "a"): the caller supplies the stream ID; no default, never generated here; absent or empty is refused. */
function requireStreamId(streamId: string | undefined): string {
  if (typeof streamId !== "string" || streamId.length === 0) {
    throw new Error("--stream-id is required: it names the sequence this receipt belongs to (no default; nothing was written)");
  }
  return streamId;
}

type SignParams = {
  issuerId: string;
  keyVersion: number;
  nonce: Uint8Array;
  counter: bigint;
  timestamp: string;
  bundleVersion: number;
  payload: Uint8Array;
  outputPath: string;
  streamId?: string;
  receiptKind?: string;
  prevHash?: Uint8Array | null;
  tagged?: boolean;
};

/**
 * ES256 / ESP256 counterpart of `signWithImplOwnedKeyCleanup`: the 32-byte private scalar is read from the
 * key file as hex, the signer is built with node:crypto, the receipt is issued through the core
 * `issueEs256Attestation` (which checks the signature against the derived public key before returning),
 * and the scalar buffer is overwritten with zeros in a finally block.
 */
export function signEs256WithImplOwnedKeyCleanup(secretKey: Uint8Array, alg: "ES256" | "ESP256", params: SignParams): number {
  try {
    if (secretKey.length !== 32) {
      throw new Error(`secret key must decode to 32 bytes; got ${String(secretKey.length)}`);
    }
    if (params.nonce.length !== 16) {
      throw new Error(`nonce must be 16 bytes (32 hex chars); got ${String(params.nonce.length)}`);
    }
    const kp = es256KeyPairFromPrivateScalar(secretKey);
    const envelope = issueEs256Attestation({
      issuerId: params.issuerId,
      keyVersion: params.keyVersion,
      publicKey: kp.publicKey,
      sign: kp.sign,
      alg: alg === "ES256" ? ES256_ALG : ESP256_ALG,
      nonce: params.nonce,
      counter: params.counter,
      timestamp: params.timestamp,
      bundleVersion: params.bundleVersion,
      payload: params.payload,
      streamId: requireStreamId(params.streamId),
      ...(params.receiptKind !== undefined ? { receiptKind: params.receiptKind } : {}),
      ...(params.prevHash !== undefined ? { prevHash: params.prevHash } : {}),
      ...(params.tagged === true ? { emitTag18: true } : {}),
    });
    writeFileSync(params.outputPath, envelope);
    return envelope.length;
  } finally {
    zeroizeSecretKey(secretKey);
  }
}

/**
 * Internal helper that owns the impl-owned secret-key buffer's lifecycle.
 *
 * Accepts a freshly-created mutable `secretKey` Uint8Array plus the
 * remaining signing parameters, performs the rest of the signing operation
 * (length checks, public-key derivation, COSE issuance, output write), and
 * always overwrites the supplied `secretKey` buffer with zeros in a finally
 * block — cleanup runs after both successful and failed signing.
 *
 * Exported for testing only. Public CLI behavior is unchanged.
 */
export function signWithImplOwnedKeyCleanup(
  secretKey: Uint8Array,
  params: {
    issuerId: string;
    keyVersion: number;
    nonce: Uint8Array;
    counter: bigint;
    timestamp: string;
    bundleVersion: number;
    payload: Uint8Array;
    outputPath: string;
    streamId?: string;
    receiptKind?: string;
    prevHash?: Uint8Array | null;
    tagged?: boolean;
  },
): number {
  try {
    if (secretKey.length !== 32) {
      throw new Error(
        `secret key must decode to 32 bytes; got ${String(secretKey.length)}`,
      );
    }
    if (params.nonce.length !== 16) {
      throw new Error(
        `nonce must be 16 bytes (32 hex chars); got ${String(params.nonce.length)}`,
      );
    }
    const publicKey = ed25519PublicKey(secretKey);
    const input: IssuanceInput = {
      issuerId: params.issuerId,
      keyVersion: params.keyVersion,
      secretKey,
      publicKey,
      nonce: params.nonce,
      counter: params.counter,
      timestamp: params.timestamp,
      bundleVersion: params.bundleVersion,
      payload: params.payload,
      streamId: requireStreamId(params.streamId),
      ...(params.receiptKind !== undefined ? { receiptKind: params.receiptKind } : {}),
      ...(params.prevHash !== undefined ? { prevHash: params.prevHash } : {}),
      ...(params.tagged === true ? { emitTag18: true } : {}),
    };
    const envelope = issueAttestationWithSecretKeyCleanup(input);
    writeFileSync(params.outputPath, envelope);
    return envelope.length;
  } finally {
    zeroizeSecretKey(secretKey);
  }
}

import { ArgsError, flagValue, formatHelp, parseArgs, type FlagSpec } from "../util/args.ts";
import { DEFAULT_MAX_BYTES, parseMaxBytesFlag, readBoundedFile, readBoundedFileText } from "../util/bounded-read.ts";
import { hexToBytes } from "../util/hex.ts";
import { loadSecretKey } from "../util/pem.ts";

const SPECS: ReadonlyArray<FlagSpec> = [
  { name: "--payload", required: true, takesValue: true, description: "path to the payload file to sign" },
  { name: "--key", required: true, takesValue: true, description: "path to the secret-key file (32 bytes as hex: an Ed25519 seed, or a P-256 private scalar with --alg ES256|ESP256; or one unencrypted PEM block, PKCS#8 for Ed25519 or P-256, SEC1 for P-256)" },
  { name: "--key-format", required: false, takesValue: true, description: "key file format: auto (default; PEM when the file starts with -----BEGIN), hex or pem" },
  { name: "--alg", required: false, takesValue: true, description: "signature algorithm: EdDSA (default), ES256 (COSE -7) or ESP256 (COSE -9); the verifier bundle must hold a 32-byte Ed25519 key or a 65-byte P-256 point to match" },
  { name: "--issuer", required: true, takesValue: true, description: "issuer identifier string" },
  { name: "--counter", required: true, takesValue: true, description: "monotonic counter (non-negative integer)" },
  { name: "--bundle-version", required: true, takesValue: true, description: "trust-anchor bundle version" },
  { name: "--key-version", required: false, takesValue: true, description: "issuer key version (default: 0)" },
  { name: "--nonce", required: false, takesValue: true, description: "16-byte nonce as hex (default: cryptographically random)" },
  { name: "--timestamp", required: false, takesValue: true, description: "RFC3339-UTC timestamp (default: current UTC)" },
  { name: "--stream-id", required: true, takesValue: true, description: "stream id: names the SEQUENCE this receipt belongs to (one id for the whole sequence, not a new one per request); required, there is no default" },
  { name: "--receipt-kind", required: false, takesValue: true, description: "receipt kind string" },
  { name: "--prev-hash", required: false, takesValue: true, description: 'previous receipt content hash (64 hex chars) or "none" for an explicit genesis marker' },
  { name: "--tagged", required: false, takesValue: false, description: "write the CBOR tag 18 (COSE_Sign1) form for outside COSE libraries; Blackbox verify reads the untagged form only" },
  { name: "--output", required: true, takesValue: true, description: "path to write the signed envelope to" },
  { name: "--max-bytes", required: false, takesValue: true, description: `max bytes per file read (default: ${String(DEFAULT_MAX_BYTES)})` },
];

function showHelp(): void {
  console.log(
    formatHelp(
      "blackbox sign [options]",
      SPECS,
      "Issue a signed COSE_Sign1 attestation over a payload file.",
    ),
  );
}

function toRfc3339Utc(d: Date): string {
  return d.toISOString().replace(/\.\d+Z$/, "Z");
}

function parseNonNegativeInt(s: string, label: string): number {
  const n = Number(s);
  if (!Number.isInteger(n) || n < 0 || !Number.isSafeInteger(n)) {
    throw new Error(`${label} must be a non-negative safe integer; got "${s}"`);
  }
  return n;
}

export function runSign(argv: ReadonlyArray<string>): number {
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
    const payloadPath = flagValue(args, "--payload")!;
    const keyPath = flagValue(args, "--key")!;
    const issuerId = flagValue(args, "--issuer")!;
    const counter = BigInt(flagValue(args, "--counter")!);
    if (counter < 0n) {
      throw new Error("--counter must be non-negative");
    }
    const bundleVersion = parseNonNegativeInt(flagValue(args, "--bundle-version")!, "--bundle-version");
    const keyVersion = parseNonNegativeInt(flagValue(args, "--key-version") ?? "0", "--key-version");
    const nonceArg = flagValue(args, "--nonce");
    const timestamp = flagValue(args, "--timestamp") ?? toRfc3339Utc(new Date());
    const outputPath = flagValue(args, "--output")!;
    const maxBytes = parseMaxBytesFlag(flagValue(args, "--max-bytes"));

    const algRaw = flagValue(args, "--alg") ?? "EdDSA";
    if (algRaw !== "EdDSA" && algRaw !== "ES256" && algRaw !== "ESP256") {
      throw new Error(`--alg must be EdDSA, ES256 or ESP256; got "${algRaw}"`);
    }
    const algFlag: "EdDSA" | "ES256" | "ESP256" = algRaw;
    const payloadBuf = readBoundedFile(payloadPath, { maxBytes, label: "payload file" });
    const nonce =
      nonceArg !== undefined ? hexToBytes(nonceArg) : new Uint8Array(randomBytes(16));

    const keyFormatRaw = flagValue(args, "--key-format") ?? "auto";
    if (keyFormatRaw !== "auto" && keyFormatRaw !== "hex" && keyFormatRaw !== "pem") {
      throw new Error(`--key-format must be auto, hex or pem; got "${keyFormatRaw}"`);
    }
    const secretKey = loadSecretKey(
      readBoundedFileText(keyPath, { maxBytes, label: "secret-key file" }),
      keyFormatRaw,
      algFlag,
      hexToBytes,
    );
    const streamId = flagValue(args, "--stream-id");
    const receiptKind = flagValue(args, "--receipt-kind");
    const prevHashFlag = flagValue(args, "--prev-hash");
    let prevHash: Uint8Array | null | undefined;
    if (prevHashFlag !== undefined) {
      if (prevHashFlag === "none") prevHash = null;
      else {
        prevHash = hexToBytes(prevHashFlag);
        if (prevHash.length !== 32) throw new Error(`--prev-hash must be 64 hex characters (32 bytes); got ${String(prevHash.length)} bytes`);
      }
    }
    const params: SignParams = {
      issuerId,
      keyVersion,
      nonce,
      counter,
      timestamp,
      bundleVersion,
      payload: new Uint8Array(payloadBuf),
      outputPath,
      ...(streamId !== undefined ? { streamId } : {}),
      ...(receiptKind !== undefined ? { receiptKind } : {}),
      ...(prevHash !== undefined ? { prevHash } : {}),
      ...(args.flags.get("--tagged") === true ? { tagged: true } : {}),
    };
    const envelopeLength =
      algFlag === "EdDSA"
        ? signWithImplOwnedKeyCleanup(secretKey, params)
        : signEs256WithImplOwnedKeyCleanup(secretKey, algFlag, params);
    console.log(`signed: wrote ${String(envelopeLength)} bytes to ${outputPath}`);
    return 0;
  } catch (err) {
    console.error(`error: ${(err as Error).message}`);
    return 1;
  }
}
