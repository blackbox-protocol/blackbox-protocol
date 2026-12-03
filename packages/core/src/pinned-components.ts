// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol
//
// Pinned-component check (W1 candidate, bounded module).
//
// PRODUCT EXPOSURE: internal source, not exported from "./index.ts" and not reachable through any
// @blackbox/core package subpath. No CLI command, gate or connector calls it.
// CONNECTED (LF1): the private workspace package @blackbox/referee imports it by relative source
// path and enforces it in its verifier entry point (verifyReceipt / verifyRunReceipt) for BB-PLAN-2
// plans, and in the EU adapter registry before any adapter process starts. Whether to expose it
// publicly remains an Owner/Chair decision. It is not a Honesty Kit and does not verify a seal or
// a ledger.
//
// Origin of the rule. A historical Python verifier (evidence-substrate ES.3, 2026-06-25) walked
// the pin list and, for each file-backed entry, hashed the pinned file only when the file
// existed:
//
//     if ap and os.path.isfile(ap):  ...compare hash...      # no else branch
//
// A pinned component whose file was absent therefore produced no finding and the match flag
// stayed true: an absent required file was accepted. This module closes that gap.
//
// Contract implemented (pin-list entry shape written by the ES.1 planner):
//   - identity_kind "real_file_sha256": a REQUIRED, file-backed component. Fields used:
//       logical_name (non-empty string), artifact_path (non-empty string),
//       artifact_sha256 (64 lowercase hex), byte_length (optional non-negative integer).
//     The file MUST be readable and MUST match artifact_sha256 (and byte_length when given).
//   - identity_kind "synthetic_placeholder": NOT file-backed. There is no file to check, so it
//     is recorded as NOT_FILE_BACKED rather than skipped silently. Its artifact_path must start
//     with "synthetic://"; a placeholder that names a real path is malformed (otherwise a
//     file-backed component could be downgraded to skip its check).
//   - any other identity_kind, or a missing one, is a finding (never ignored).
//   - a pin list with no required component at all is a finding (an empty list proves nothing).
//
// File access is injected (`readComponent`) so this module imports no `node:*` API and keeps
// the browser-bundle contract of @blackbox/core. `readComponent` returns the bytes, or `null`
// when the file does not exist. Any other return value, or a throw, is a finding.

import { sha256 } from "./primitives.ts";

export type PinnedComponentFindingCode =
  | "PIN_LIST_NOT_ARRAY"
  | "PIN_LIST_EMPTY"
  | "PIN_ENTRY_MALFORMED"
  | "PIN_ENTRY_UNKNOWN_KIND"
  | "NO_REQUIRED_COMPONENT"
  | "PINNED_COMPONENT_MISSING"
  | "PINNED_COMPONENT_UNREADABLE"
  | "PINNED_COMPONENT_HASH_MISMATCH"
  | "PINNED_COMPONENT_LENGTH_MISMATCH";

export interface PinnedComponentFinding {
  readonly code: PinnedComponentFindingCode;
  readonly logicalName: string | null;
  readonly artifactPath: string | null;
  readonly detail: string;
}

export type PinnedComponentStatus = "MATCH" | "NOT_FILE_BACKED" | "MISSING" | "UNREADABLE" | "MISMATCH";

export interface PinnedComponentCheck {
  readonly logicalName: string;
  readonly artifactPath: string;
  readonly required: boolean;
  readonly status: PinnedComponentStatus;
}

export interface PinnedComponentResult {
  /** true only when there are no findings AND at least one required component was checked. */
  readonly ok: boolean;
  readonly findings: ReadonlyArray<PinnedComponentFinding>;
  readonly checks: ReadonlyArray<PinnedComponentCheck>;
  readonly requiredCount: number;
  readonly notFileBackedCount: number;
}

/** Returns the file bytes, or `null` when the file does not exist. */
export type ComponentReader = (artifactPath: string) => Uint8Array | null;

const SHA256_HEX = /^[0-9a-f]{64}$/;
const SYNTHETIC_PREFIX = "synthetic://";

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
function nonEmptyString(v: unknown): v is string {
  return typeof v === "string" && v.length > 0;
}
function hex(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += (bytes[i] as number).toString(16).padStart(2, "0");
  return s;
}

class Collector {
  readonly findings: PinnedComponentFinding[] = [];
  readonly checks: PinnedComponentCheck[] = [];
  requiredCount = 0;
  notFileBackedCount = 0;
  add(code: PinnedComponentFindingCode, logicalName: string | null, artifactPath: string | null, detail: string): void {
    this.findings.push({ code, logicalName, artifactPath, detail });
  }
  result(): PinnedComponentResult {
    if (this.requiredCount === 0 && !this.findings.some((f) => f.code === "PIN_LIST_NOT_ARRAY" || f.code === "PIN_LIST_EMPTY")) {
      this.add("NO_REQUIRED_COMPONENT", null, null, "no required file-backed component was present to check");
    }
    return {
      ok: this.findings.length === 0 && this.requiredCount > 0,
      findings: this.findings,
      checks: this.checks,
      requiredCount: this.requiredCount,
      notFileBackedCount: this.notFileBackedCount,
    };
  }
}

function checkRequiredFile(c: Collector, e: Record<string, unknown>, read: ComponentReader): void {
  const name = e["logical_name"];
  const path = e["artifact_path"];
  const want = e["artifact_sha256"];
  const len = e["byte_length"];
  const nameOrNull = typeof name === "string" ? name : null;
  const pathOrNull = typeof path === "string" ? path : null;
  if (!nonEmptyString(name) || !nonEmptyString(path) || typeof want !== "string" || !SHA256_HEX.test(want)) {
    c.add("PIN_ENTRY_MALFORMED", nameOrNull, pathOrNull,
      "required entry needs non-empty logical_name and artifact_path and a 64-character lowercase hex artifact_sha256");
    return;
  }
  if (len !== undefined && !(typeof len === "number" && Number.isSafeInteger(len) && len >= 0)) {
    c.add("PIN_ENTRY_MALFORMED", name, path, "byte_length, when present, must be a non-negative integer");
    return;
  }
  c.requiredCount++;
  let bytes: Uint8Array | null;
  try {
    bytes = read(path);
  } catch (err) {
    c.checks.push({ logicalName: name, artifactPath: path, required: true, status: "UNREADABLE" });
    c.add("PINNED_COMPONENT_UNREADABLE", name, path, `read failed: ${err instanceof Error ? err.message : String(err)}`);
    return;
  }
  if (bytes === null) {
    // The historical defect: this branch used to be silent.
    c.checks.push({ logicalName: name, artifactPath: path, required: true, status: "MISSING" });
    c.add("PINNED_COMPONENT_MISSING", name, path, "required pinned component file is absent");
    return;
  }
  if (!(bytes instanceof Uint8Array)) {
    c.checks.push({ logicalName: name, artifactPath: path, required: true, status: "UNREADABLE" });
    c.add("PINNED_COMPONENT_UNREADABLE", name, path, "reader returned neither bytes nor null");
    return;
  }
  const got = hex(sha256(bytes));
  if (got !== want) {
    c.checks.push({ logicalName: name, artifactPath: path, required: true, status: "MISMATCH" });
    c.add("PINNED_COMPONENT_HASH_MISMATCH", name, path, `expected ${want} observed ${got}`);
    return;
  }
  if (typeof len === "number" && len !== bytes.length) {
    c.checks.push({ logicalName: name, artifactPath: path, required: true, status: "MISMATCH" });
    c.add("PINNED_COMPONENT_LENGTH_MISMATCH", name, path, `expected ${String(len)} bytes observed ${String(bytes.length)}`);
    return;
  }
  c.checks.push({ logicalName: name, artifactPath: path, required: true, status: "MATCH" });
}

/**
 * Check a pin list (`entries` array of the ES.1 pin-list contract). Fails closed: every
 * required component must be present and match; anything unrecognised is a finding.
 */
export function checkPinnedComponents(entries: unknown, readComponent: ComponentReader): PinnedComponentResult {
  const c = new Collector();
  if (!Array.isArray(entries)) {
    c.add("PIN_LIST_NOT_ARRAY", null, null, "pin list entries must be an array");
    return c.result();
  }
  if (entries.length === 0) {
    c.add("PIN_LIST_EMPTY", null, null, "pin list has no entries");
    return c.result();
  }
  for (const e of entries as unknown[]) {
    if (!isRecord(e)) {
      c.add("PIN_ENTRY_MALFORMED", null, null, "pin entry is not an object");
      continue;
    }
    const kind = e["identity_kind"];
    if (kind === "real_file_sha256") {
      checkRequiredFile(c, e, readComponent);
    } else if (kind === "synthetic_placeholder") {
      const name = e["logical_name"];
      const path = e["artifact_path"];
      if (!nonEmptyString(name) || !nonEmptyString(path) || !path.startsWith(SYNTHETIC_PREFIX)) {
        c.add("PIN_ENTRY_MALFORMED", typeof name === "string" ? name : null, typeof path === "string" ? path : null,
          `synthetic placeholder needs a logical_name and an artifact_path starting with ${SYNTHETIC_PREFIX}`);
      } else {
        c.notFileBackedCount++;
        c.checks.push({ logicalName: name, artifactPath: path, required: false, status: "NOT_FILE_BACKED" });
      }
    } else {
      c.add("PIN_ENTRY_UNKNOWN_KIND", typeof e["logical_name"] === "string" ? e["logical_name"] : null,
        typeof e["artifact_path"] === "string" ? e["artifact_path"] : null,
        `identity_kind ${typeof kind === "string" ? JSON.stringify(kind) : "(absent or not a string)"} is not recognised`);
    }
  }
  return c.result();
}

/**
 * Check a component-identity list (`components` array of the ES.3 identity file). Every
 * listed component is required and file-backed (the contract has no placeholder kind there).
 */
export function checkComponentIdentityList(components: unknown, readComponent: ComponentReader): PinnedComponentResult {
  const c = new Collector();
  if (!Array.isArray(components)) {
    c.add("PIN_LIST_NOT_ARRAY", null, null, "component list must be an array");
    return c.result();
  }
  if (components.length === 0) {
    c.add("PIN_LIST_EMPTY", null, null, "component list has no entries");
    return c.result();
  }
  for (const e of components as unknown[]) {
    if (!isRecord(e)) {
      c.add("PIN_ENTRY_MALFORMED", null, null, "component entry is not an object");
      continue;
    }
    checkRequiredFile(c, e, readComponent);
  }
  return c.result();
}
