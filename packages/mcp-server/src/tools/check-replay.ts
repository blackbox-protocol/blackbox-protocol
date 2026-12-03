// SPDX-License-Identifier: Apache-2.0
//
// Tool: check_replay
//
// READ-ONLY replay-scope inspection. Wraps @blackbox/core's
// serializeReplayScope to normalize a caller-supplied replay scope
// (issuerKeyId + streamId) into the deterministic scope key the replay
// tracker would use. Optionally accepts a (nonce, counter) tuple and
// validates the shape of those values WITHOUT recording anything.
//
// Stateful replay-tracker mutation is intentionally NOT exposed by the
// MCP surface. Any state-mutating replay-record operation must be done
// by the host application using @blackbox/core directly, where the
// tracker lifecycle and durability semantics are caller-owned.

import { serializeReplayScope } from "@blackbox/core";
import type { KeyId, ReplayScope } from "@blackbox/core";
import { LIMITS } from "../schemas/limits.ts";
import {
  bytesToHex,
  decodeBytes,
  requireBigIntDigits,
  requireOptionalString,
  requirePlainObject,
  requireString,
} from "../security/validate.ts";
import { parseKeyId } from "./verify-receipt.ts";

export interface CheckReplayResult {
  readonly mode: "read_only_inspection";
  readonly normalizedScopeKey: string;
  readonly scope: {
    readonly issuerKeyId: { readonly issuerId: string; readonly keyVersion: number };
    readonly streamId: string;
  };
  readonly attempt?: {
    readonly nonceHex: string;
    readonly nonceByteLength: number;
    readonly counter: string;
  };
  readonly stateMutation: false;
  readonly note: string;
}

const READ_ONLY_NOTE =
  "check_replay is intentionally read-only. State-mutating replay tracking is not exposed via MCP; use @blackbox/core directly in the host application.";

export function checkReplay(rawParams: unknown): CheckReplayResult {
  const params = requirePlainObject(rawParams, "params");
  const scopeObj = requirePlainObject(params["scope"], "params.scope");
  const issuerKeyId: KeyId = parseKeyId(
    scopeObj["issuerKeyId"],
    "params.scope.issuerKeyId"
  );
  const streamId = requireString(
    scopeObj["streamId"],
    "params.scope.streamId",
    LIMITS.MAX_STRING_LENGTH
  );
  const scope: ReplayScope = { issuerKeyId, streamId };
  const normalizedScopeKey = serializeReplayScope(scope);
  const attemptInput = params["attempt"];
  let attempt: CheckReplayResult["attempt"];
  if (attemptInput !== undefined && attemptInput !== null) {
    const attemptObj = requirePlainObject(attemptInput, "params.attempt");
    const nonceEncoding = requireOptionalString(
      attemptObj["nonceEncoding"],
      "params.attempt.nonceEncoding",
      16
    );
    const nonceBytes = decodeBytes(
      nonceEncoding ?? "hex",
      attemptObj["nonce"],
      "params.attempt.nonce",
      256
    );
    const counter = requireBigIntDigits(
      attemptObj["counter"],
      "params.attempt.counter"
    );
    attempt = {
      nonceHex: bytesToHex(nonceBytes),
      nonceByteLength: nonceBytes.length,
      counter: counter.toString(),
    };
  }
  const result: CheckReplayResult = {
    mode: "read_only_inspection",
    normalizedScopeKey,
    scope: {
      issuerKeyId: {
        issuerId: issuerKeyId.issuerId,
        keyVersion: issuerKeyId.keyVersion,
      },
      streamId,
    },
    ...(attempt !== undefined && { attempt }),
    stateMutation: false,
    note: READ_ONLY_NOTE,
  };
  return result;
}
