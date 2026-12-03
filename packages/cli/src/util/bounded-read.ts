// SPDX-License-Identifier: Apache-2.0
// Bounded file-read helper for the CLI.
//
// Centralizes max-bytes enforcement for every path the CLI loads from disk.
// Reads filesystem metadata via statSync before issuing readFileSync so an
// over-cap file is rejected without loading its contents into memory.
//
// Default cap is 64 MiB (67_108_864 bytes), well above any legitimate input
// the documented CLI surface accepts (envelope receipts, payload files,
// 32-byte hex key files, JSON trust-anchor bundles). Callers may override
// the cap via the `--max-bytes` flag, which is parsed in each command.

import { readFileSync, statSync } from "node:fs";

export const DEFAULT_MAX_BYTES = 67_108_864;

export interface BoundedReadOptions {
  readonly maxBytes?: number;
  readonly label?: string;
}

export function validateMaxBytes(n: number, label = "--max-bytes"): number {
  if (typeof n !== "number" || !Number.isFinite(n) || Number.isNaN(n)) {
    throw new Error(`${label} must be a finite number; got ${String(n)}`);
  }
  if (!Number.isInteger(n)) {
    throw new Error(`${label} must be an integer; got ${String(n)}`);
  }
  if (!Number.isSafeInteger(n)) {
    throw new Error(`${label} must be a safe integer; got ${String(n)}`);
  }
  if (n <= 0) {
    throw new Error(`${label} must be a positive integer; got ${String(n)}`);
  }
  return n;
}

export function parseMaxBytesFlag(raw: string | undefined): number {
  if (raw === undefined) return DEFAULT_MAX_BYTES;
  const n = Number(raw);
  return validateMaxBytes(n);
}

function checkBounded(path: string, opts: BoundedReadOptions | undefined): { cap: number; label: string } {
  const cap = opts?.maxBytes !== undefined ? validateMaxBytes(opts.maxBytes) : DEFAULT_MAX_BYTES;
  const label = opts?.label ?? path;
  let stat;
  try {
    stat = statSync(path);
  } catch (err) {
    const e = err as NodeJS.ErrnoException;
    throw new Error(
      `cannot stat ${label}: ${typeof e.code === "string" ? e.code : (e.message ?? String(err))}`,
    );
  }
  if (!stat.isFile()) {
    throw new Error(`${label} is not a regular file`);
  }
  if (stat.size > cap) {
    throw new Error(
      `${label} exceeds maximum size of ${String(cap)} bytes; got ${String(stat.size)} bytes`,
    );
  }
  return { cap, label };
}

export function readBoundedFile(path: string, opts?: BoundedReadOptions): Buffer {
  checkBounded(path, opts);
  return readFileSync(path);
}

export function readBoundedFileText(path: string, opts?: BoundedReadOptions): string {
  checkBounded(path, opts);
  return readFileSync(path, "utf8");
}
