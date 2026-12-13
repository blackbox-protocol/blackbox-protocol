// SPDX-License-Identifier: Apache-2.0
// blackbox verify â€” verify a COSE_Sign1 envelope against a trust anchor bundle.

import { parseEnvelope, parseProtectedHeaders, verifyAttestation } from "@blackbox/core";
import type {
  ChainVerificationMode,
  KeyId,
  ReplayVerificationMode,
  VerificationContext,
} from "@blackbox/core";
import { createFileBackedReplayTracker } from "@blackbox/core/replay-tracker-file";

import { ArgsError, flagValue, formatHelp, hasFlag, parseArgs, type FlagSpec } from "../util/args.ts";
import { DEFAULT_MAX_BYTES, parseMaxBytesFlag, readBoundedFile } from "../util/bounded-read.ts";
import { loadTrustAnchorBundle } from "../util/bundle.ts";
import { hexToBytes } from "../util/hex.ts";

const SPECS: ReadonlyArray<FlagSpec> = [
  { name: "--replay-state", required: false, takesValue: true, description: "path of a file-backed replay-state file; turns the replay axis on (default mode: strict)" },
  { name: "--replay-mode", required: false, takesValue: true, description: "replay mode: strict | inspect | legacy (needs --replay-state for strict)" },
  { name: "--stream-id", required: false, takesValue: true, description: "expected stream id; verification fails if the receipt carries another" },
  { name: "--receipt-kind", required: false, takesValue: true, description: "expected receipt kind; verification fails if the receipt carries another" },
  { name: "--chain-mode", required: false, takesValue: true, description: "chain mode for one receipt: strict | genesis | legacy" },
  { name: "--prev-hash", required: false, takesValue: true, description: "trusted predecessor receipt content hash (64 hex chars) for --chain-mode strict" },
  { name: "--bundle", required: true, takesValue: true, description: "path to trust-anchor bundle JSON" },
  { name: "--signer-key-id", required: true, takesValue: true, description: 'signer key id, "<issuerId>:<keyVersion>"' },
  { name: "--json", required: false, takesValue: false, description: "emit machine-readable JSON instead of a table" },
  { name: "--max-bytes", required: false, takesValue: true, description: `max bytes per file read (default: ${String(DEFAULT_MAX_BYTES)})` },
];

function showHelp(): void {
  console.log(
    formatHelp(
      "blackbox verify <envelope-file> [options]",
      SPECS,
      "Verify a COSE_Sign1 envelope against a trust-anchor bundle (seven separated verdict axes: cryptographic / semantic / authorization / temporal / revocation / replay / chain; replay and chain print not_evaluated unless their flags are given).",
    ),
  );
}

function parseSignerKeyId(s: string): KeyId {
  const lastColon = s.lastIndexOf(":");
  if (lastColon === -1) {
    throw new Error(`--signer-key-id must be "<issuerId>:<keyVersion>"; got "${s}"`);
  }
  const issuerId = s.slice(0, lastColon);
  if (issuerId.length === 0) {
    throw new Error(`--signer-key-id issuerId is empty in "${s}"`);
  }
  const keyVersionStr = s.slice(lastColon + 1);
  if (!/^[0-9]+$/.test(keyVersionStr)) {
    throw new Error(`--signer-key-id keyVersion must be a base-10 non-negative integer; got "${keyVersionStr}"`);
  }
  const keyVersion = Number(keyVersionStr);
  if (!Number.isInteger(keyVersion) || keyVersion < 0 || !Number.isSafeInteger(keyVersion)) {
    throw new Error(`--signer-key-id keyVersion must be a non-negative safe integer; got "${keyVersionStr}"`);
  }
  return { issuerId, keyVersion };
}

export function runVerify(argv: ReadonlyArray<string>): number {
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
      throw new ArgsError("verify requires exactly one positional argument: <envelope-file>");
    }
    const envelopePath = args.positional[0]!;
    const bundlePath = flagValue(args, "--bundle")!;
    const signerKeyId = parseSignerKeyId(flagValue(args, "--signer-key-id")!);
    const json = hasFlag(args, "--json");
    const maxBytes = parseMaxBytesFlag(flagValue(args, "--max-bytes"));

    const envelopeBytes = new Uint8Array(
      readBoundedFile(envelopePath, { maxBytes, label: "envelope file" }),
    );
    const bundle = loadTrustAnchorBundle(bundlePath, maxBytes);

    const replayState = flagValue(args, "--replay-state");
    const replayModeFlag = flagValue(args, "--replay-mode");
    const streamIdFlag = flagValue(args, "--stream-id");
    const kindFlag = flagValue(args, "--receipt-kind");
    const chainModeFlag = flagValue(args, "--chain-mode");
    const prevHashFlag = flagValue(args, "--prev-hash");
    const anyContextFlag = [replayState, replayModeFlag, streamIdFlag, kindFlag, chainModeFlag, prevHashFlag].some((v) => v !== undefined);

    let result: ReturnType<typeof verifyAttestation>;
    if (!anyContextFlag) {
      // No context flag: identical to the behaviour before the replay/chain/clock flags existed.
      result = verifyAttestation(envelopeBytes, signerKeyId, bundle);
    } else {
      let replayMode: ReplayVerificationMode | undefined;
      if (replayModeFlag !== undefined) {
        if (replayModeFlag !== "strict" && replayModeFlag !== "inspect" && replayModeFlag !== "legacy") {
          throw new ArgsError(`--replay-mode must be strict, inspect or legacy; got "${replayModeFlag}"`);
        }
        replayMode = replayModeFlag;
      } else if (replayState !== undefined) {
        replayMode = "strict";
      }
      let chainMode: ChainVerificationMode | undefined;
      if (chainModeFlag !== undefined) {
        if (chainModeFlag !== "strict" && chainModeFlag !== "genesis" && chainModeFlag !== "legacy") {
          throw new ArgsError(`--chain-mode must be strict, genesis or legacy; got "${chainModeFlag}"`);
        }
        chainMode = chainModeFlag;
      }
      let trustedPrev: Uint8Array | undefined;
      if (prevHashFlag !== undefined) {
        trustedPrev = hexToBytes(prevHashFlag);
        if (trustedPrev.length !== 32) throw new ArgsError(`--prev-hash must be 64 hex characters (32 bytes); got ${String(trustedPrev.length)} bytes`);
      }
      if (streamIdFlag !== undefined || kindFlag !== undefined) {
        const headers = parseProtectedHeaders(parseEnvelope(envelopeBytes).protectedHeaders);
        if (streamIdFlag !== undefined && headers.streamId !== streamIdFlag) {
          throw new Error(`--stream-id mismatch: receipt carries ${headers.streamId === undefined ? "no stream id" : `"${headers.streamId}"`}`);
        }
        if (kindFlag !== undefined && headers.receiptKind !== kindFlag) {
          throw new Error(`--receipt-kind mismatch: receipt carries ${headers.receiptKind === undefined ? "no receipt kind" : `"${headers.receiptKind}"`}`);
        }
      }
      const context: VerificationContext = {
        ...(replayState !== undefined ? { replayTracker: createFileBackedReplayTracker(replayState) } : {}),
        ...(replayMode !== undefined ? { replayMode } : {}),
        ...(chainMode !== undefined ? { chainMode } : {}),
        ...(trustedPrev !== undefined ? { trustedPrevChainHeadHash: trustedPrev } : {}),
      };
      result = verifyAttestation(envelopeBytes, signerKeyId, bundle, context);
    }

    if (json) {
      console.log(
        JSON.stringify(
          {
            composite: result.composite,
            axes: result.axes,
            perAxisErrors: result.perAxisErrors,
          },
          null,
          2,
        ),
      );
    } else {
      // VERIFY-NOT-EVALUATED-1 (reporting only): the axes that were not evaluated are named next to the verdict; the exit code and
      // the --json output are unchanged.
      const notEvaluated = (["replay", "chain"] as const).filter((a) => result.axes[a] === "not_evaluated");
      console.log(`composite: ${result.composite ? "PASS" : "FAIL"}${notEvaluated.length > 0 ? ` (not evaluated: ${notEvaluated.join(", ")})` : ""}`);
      // ORDER GROUP 1 Stage 2 (#5): wording only; the exit code and the --json output are unchanged.
      console.log("note: verifying is not authorizing. Only the Blackbox gate allows an action.");
      // Chair final order 16a: say it plainly when the replay axis was not evaluated (no replay state given); wording only, the exit code
      // and the --json output are unchanged.
      if (result.axes.replay !== true && result.axes.replay !== false) {
        console.log("REPLAY NOT EVALUATED: no replay state was checked, so this result does not show the receipt was not used before; it is not an authorization to execute an action.");
      }
      console.log("");
      console.log("  axis            | verdict");
      console.log("  ----------------+--------");
      const axisOrder: ReadonlyArray<keyof typeof result.axes> = [
        "cryptographic",
        "semantic",
        "authorization",
        "temporal",
        "revocation",
        "replay",
        "chain",
      ];
      for (const axis of axisOrder) {
        const ok = result.axes[axis];
        let label: string;
        if (ok === true) label = "pass";
        else if (ok === false) label = "FAIL";
        else label = "not_evaluated";
        console.log(`  ${axis.padEnd(15)} | ${label}`);
      }
      if (result.perAxisErrors.length > 0) {
        console.log("");
        console.log("errors:");
        for (const e of result.perAxisErrors) {
          console.log(`  [${e.axis}] ${e.code}: ${e.message}`);
        }
      }
    }
    return result.composite ? 0 : 1;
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
