// SPDX-License-Identifier: Apache-2.0
// blackbox — public CLI for the verifier substrate.
//
// Subcommands: sign, verify, inspect, cosign.

import { runCosign } from "./commands/cosign.ts";
import { runInspect } from "./commands/inspect.ts";
import { runSign } from "./commands/sign.ts";
import { runVerify } from "./commands/verify.ts";

function printTopLevelHelp(): void {
  console.log(`Usage: blackbox <command> [options]

Commands:
  sign     Issue a signed COSE_Sign1 attestation over a payload file
  verify   Verify a COSE_Sign1 envelope against a trust-anchor bundle
  inspect  Inspect a COSE_Sign1 envelope's structure (no cryptographic verification)
  cosign   Append a cosigner signature to an existing COSE_Sign multi-signer envelope

Run 'blackbox <command> --help' for command-specific options.`);
}

function main(): number {
  const argv = process.argv.slice(2);
  const cmd = argv[0];
  const rest = argv.slice(1);
  switch (cmd) {
    case "sign":
      return runSign(rest);
    case "verify":
      return runVerify(rest);
    case "inspect":
      return runInspect(rest);
    case "cosign":
      return runCosign(rest);
    case "--help":
    case "-h":
    case undefined:
      printTopLevelHelp();
      return 0;
    default:
      console.error(`error: unknown command '${cmd}'`);
      console.error("");
      printTopLevelHelp();
      return 2;
  }
}

try {
  process.exit(main());
} catch (err) {
  console.error(`unhandled error: ${(err as Error).message}`);
  process.exit(1);
}
