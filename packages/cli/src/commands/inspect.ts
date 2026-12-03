// SPDX-License-Identifier: Apache-2.0
// blackbox inspect — structural inspection of a COSE_Sign1 envelope. No cryptographic verification.

import { parseEnvelope, parseProtectedHeaders } from "@blackbox/core";

import { ArgsError, flagValue, formatHelp, parseArgs, type FlagSpec } from "../util/args.ts";
import { DEFAULT_MAX_BYTES, parseMaxBytesFlag, readBoundedFile } from "../util/bounded-read.ts";
import { bytesToHex } from "../util/hex.ts";

const SPECS: ReadonlyArray<FlagSpec> = [
  { name: "--max-bytes", required: false, takesValue: true, description: `max bytes per file read (default: ${String(DEFAULT_MAX_BYTES)})` },
];

function showHelp(): void {
  console.log(
    formatHelp(
      "blackbox inspect <envelope-file>",
      SPECS,
      "Inspect a COSE_Sign1 envelope's protected headers and structural sizes. Performs NO cryptographic verification.",
    ),
  );
}

export function runInspect(argv: ReadonlyArray<string>): number {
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
    if (args.positional.length !== 1) {
      throw new ArgsError("inspect requires exactly one positional argument: <envelope-file>");
    }
    const envelopePath = args.positional[0]!;
    const maxBytes = parseMaxBytesFlag(flagValue(args, "--max-bytes"));
    const envelopeBytes = new Uint8Array(
      readBoundedFile(envelopePath, { maxBytes, label: "envelope file" }),
    );
    const envelope = parseEnvelope(envelopeBytes);
    const headers = parseProtectedHeaders(envelope.protectedHeaders);

    console.log(`envelope: ${envelopePath}`);
    console.log(`  total bytes:             ${String(envelopeBytes.length)}`);
    console.log(`  protected headers bytes: ${String(envelope.protectedHeaders.length)}`);
    console.log(`  payload bytes:           ${String(envelope.payload.length)}`);
    console.log(`  signature bytes:         ${String(envelope.signature.length)}`);
    console.log("");
    console.log("protected headers:");
    const algName = headers.alg === -8 ? "EdDSA" : headers.alg === -7 ? "ES256" : headers.alg === -9 ? "ESP256" : "unknown";
    console.log(`  alg:            ${String(headers.alg)} (${algName}; EdDSA = -8, ES256 = -7, ESP256 = -9)`);
    console.log(`  issuer_id:      ${headers.issuerId}`);
    console.log(`  key_version:    ${String(headers.keyVersion)}`);
    console.log(`  nonce (hex):    ${bytesToHex(headers.nonce)}`);
    console.log(`  counter:        ${String(headers.counter)}`);
    console.log(`  timestamp:      ${headers.timestamp}`);
    console.log(`  bundle_version: ${String(headers.bundleVersion)}`);
    return 0;
  } catch (err) {
    if (err instanceof ArgsError) {
      console.error(`error: ${err.message}`);
      console.error("");
      showHelp();
      return 2;
    }
    console.error(`error: ${(err as Error).message}`);
    return 1;
  }
}
